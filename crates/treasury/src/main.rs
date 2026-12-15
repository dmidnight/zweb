//! Offline signer. Each process owns exactly one long-lived share; DKG state and
//! signing nonces never cross a process boundary or survive an interrupted job.
use rand::rngs::OsRng;
use reddsa::frost::redpallas::{
    self as f, Identifier as Id,
    keys::{EvenY, KeyPackage, PublicKeyPackage, dkg},
    round1::SigningCommitments as Commit,
    round2::SignatureShare as Share,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value as V, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};
use zeroize::Zeroizing;
use zweb_authority::{self as authority, storage};
use zweb_treasury_wallet as wallet;
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
type Pin = [u8; 32];
fn check(b: bool) -> Result<()> {
    if b { Ok(()) } else { Err("rejected".into()) }
}
fn s(v: &V) -> Result<&str> {
    v.as_str().ok_or("expected string".into())
}
fn bytes(v: &V) -> Result<Vec<u8>> {
    Ok(hex::decode(s(v)?)?)
}
fn hash(v: &V) -> String {
    format!(
        "sha256:{}",
        hex::encode(Sha256::digest(v.to_string().as_bytes()))
    )
}
fn read(path: &str, max: usize) -> Result<Zeroizing<Vec<u8>>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let m = file.metadata()?;
    check(
        m.is_file()
            && m.uid() == unsafe { libc::geteuid() }
            && m.mode() & 0o077 == 0
            && m.nlink() == 1,
    )?;
    let mut data = Zeroizing::new(Vec::new());
    file.take(max as u64 + 1).read_to_end(&mut data)?;
    check(data.len() <= max)?;
    Ok(data)
}
fn write(path: &str, data: &[u8]) -> Result<()> {
    let p = Path::new(path);
    let m = fs::symlink_metadata(p.parent().ok_or("directory")?)?;
    check(
        p.is_absolute()
            && m.is_dir()
            && m.mode() & 0o077 == 0
            && m.uid() == unsafe { libc::geteuid() },
    )?;
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(p)?;
    file.write_all(data)?;
    file.sync_all()?;
    fs::File::open(p.parent().ok_or("directory")?)?.sync_all()?;
    Ok(())
}
fn input(limit: usize) -> Result<String> {
    let mut data = String::new();
    use std::io::BufRead;
    io::stdin()
        .lock()
        .take(limit as u64 + 1)
        .read_line(&mut data)?;
    check(data.ends_with('\n') && data.len() <= limit)?;
    data.pop();
    Ok(data)
}
fn line() -> Result<V> {
    Ok(serde_json::from_str(&input(2_000_000)?)?)
}
fn emit(v: &V) -> Result<()> {
    writeln!(io::stdout(), "{}", v)?;
    io::stdout().flush()?;
    Ok(())
}
fn roster(input: &V, n: u16) -> Result<BTreeMap<u16, V>> {
    let mut map = BTreeMap::new();
    for row in input.as_array().ok_or("expected array")? {
        let i = u16::try_from(row["id"].as_u64().ok_or("index")?)?;
        check(i > 0 && i <= n && map.insert(i, row.clone()).is_none())?;
    }
    Ok(map)
}
const DKG_PROFILE: &str = "zweb.treasury.dkg/2";

#[derive(Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Announcement {
    profile: String,
    id: u16,
    threshold: u16,
    members: u16,
    package: String,
    commitment: String,
    signer: String,
    transport: storage::Recipient,
}

#[derive(Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Delivery {
    id: u16,
    boxes: BTreeMap<u16, storage::Envelope>,
}

// Parse typed, bounded rows before checking canonical bytes. This rejects
// duplicate identities, duplicate map entries and unrecognized key formats.
fn collect<T: DeserializeOwned + Serialize>(
    n: u16,
    row_limit: usize,
    id: fn(&T) -> u16,
) -> Result<BTreeMap<u16, T>> {
    let rows: Vec<T> = authority::decode(input(2 + usize::from(n) * row_limit)?.as_bytes())?;
    check(rows.len() == usize::from(n))?;
    let mut map = BTreeMap::new();
    for row in rows {
        let i = id(&row);
        check((1..=n).contains(&i) && map.insert(i, row).is_none())?;
    }
    Ok(map)
}

fn context(transcript: &str, from: u16, to: u16) -> storage::Context {
    storage::Context {
        network: DKG_PROFILE.into(),
        epoch: 1,
        object: format!("round2/{from}/{to}"),
        version: 1,
        policy: transcript.into(),
        purpose: "treasury.dkg".into(),
    }
}

fn dkg(me: u16, t: u16, n: u16, member: &str, view: &str) -> Result<()> {
    check((2..=32).contains(&n) && t >= 2 && t <= n && me > 0 && me <= n)?;
    let id = Id::try_from(me)?;
    let (private, first) = dkg::part1(id, n, t, &mut OsRng)?;
    let signer = authority::generate()?;
    let secret = storage::Secret::generate()?;
    let mut entropy = Zeroizing::new(rand::random::<Pin>());
    let own = Announcement {
        profile: DKG_PROFILE.into(),
        id: me,
        threshold: t,
        members: n,
        package: hex::encode(first.serialize()?),
        commitment: hex::encode(Sha256::digest(entropy.as_slice())),
        signer: authority::public(&signer),
        transport: secret.recipient(&signer, DKG_PROFILE, 1)?,
    };
    emit(&json!(own))?;
    let list = collect(n, 20_480, |a: &Announcement| a.id)?;
    check(list[&me] == own)?;
    let mut others = BTreeMap::new();
    let mut signing_keys = BTreeSet::new();
    let mut kem_keys = BTreeSet::new();
    for (&i, v) in &list {
        check(
            v.profile == DKG_PROFILE
                && v.threshold == t
                && v.members == n
                && v.commitment.len() == 64
                && hex::encode(hex::decode(&v.commitment)?) == v.commitment
                && signing_keys.insert(&v.signer)
                && kem_keys.insert(s(&json!(v.transport)["kem"])?.to_owned()),
        )?;
        if i != me {
            let raw = hex::decode(&v.package)?;
            let package = dkg::round1::Package::deserialize(&raw)?;
            check(hex::encode(package.serialize()?) == v.package)?;
            others.insert(Id::try_from(i)?, package);
        }
    }
    let transcript = format!("sha384:{}", authority::digest(&(DKG_PROFILE, &list))?);
    emit(&json!({"confirm":transcript}))?;
    // The independent pin authenticates the roster and both ephemeral keys.
    check(line()? == transcript)?;
    let (private, out) = dkg::part2(private, &others)?;
    let mut boxes = BTreeMap::new();
    for (&i, v) in &list {
        if i == me {
            continue;
        }
        // Allocate once so a reallocation cannot leave an unwiped entropy copy.
        let share = Zeroizing::new(out[&Id::try_from(i)?].serialize()?);
        let mut msg = Zeroizing::new(Vec::with_capacity(entropy.len() + share.len()));
        msg.extend_from_slice(entropy.as_slice());
        msg.extend_from_slice(&share);
        // Verify the recipient certificate and encrypt separately per recipient.
        let envelope = storage::seal(
            &signer,
            &v.transport,
            &v.signer,
            &context(&transcript, me, i),
            &msg,
        )?;
        boxes.insert(i, envelope);
    }
    drop(signer);
    let sent = Delivery { id: me, boxes };
    emit(&json!(sent))?;
    // A full roster includes n*(n-1) PQ envelopes. Only the second round
    // accepts these larger lines, and only for the actual group size.
    let received = collect(n, 128 + usize::from(n - 1) * 10_240, |d: &Delivery| d.id)?;
    check(received[&me] == sent)?;
    let mut incoming = BTreeMap::new();
    for (&i, row) in &received {
        if i == me {
            continue;
        }
        check(
            row.boxes.len() == usize::from(n - 1)
                && row.boxes.keys().all(|&to| to != i && (1..=n).contains(&to)),
        )?;
        let msg = storage::open(
            &secret,
            &list[&i].signer,
            &own.signer,
            &context(&transcript, i, me),
            &row.boxes[&me],
        )?;
        check(msg.len() > 32 && hex::encode(Sha256::digest(&msg[..32])) == list[&i].commitment)?;
        for (dst, src) in entropy.iter_mut().zip(msg.iter()) {
            *dst ^= src;
        }
        incoming.insert(
            Id::try_from(i)?,
            dkg::round2::Package::deserialize(&msg[32..])?,
        );
    }
    drop(secret);
    let (share, group) = dkg::part3(&private, &others, &incoming)?;
    let even = group.has_even_y();
    let group = group.into_even_y(Some(even));
    let share = share.into_even_y(Some(even));
    let ak: Pin = group
        .verifying_key()
        .serialize()?
        .try_into()
        .map_err(|_| "ak")?;
    let fvk = Zeroizing::new(wallet::derive(ak, *entropy)?);
    let account = Account { group, fvk };
    let common = account.summary()?;
    emit(&json!({"confirm":hash(&common),"group":common}))?;
    check(line()? == hash(&common))?;
    let mut data = Zeroizing::new(b"ZWEB1".to_vec());
    data.extend_from_slice(account.fvk.as_slice());
    data.extend(account.group.serialize()?);
    write(view, &data)?;
    let mut secret = Zeroizing::new(share.serialize()?);
    secret.extend_from_slice(&data);
    // Prefix lengths belong to the local file, never to external inputs.
    let mut record = Zeroizing::new((secret.len() - data.len()).to_be_bytes().to_vec());
    record.extend_from_slice(&secret);
    write(member, &record)?;
    emit(&common)
}
struct Account {
    group: PublicKeyPackage,
    fvk: Zeroizing<[u8; 96]>,
}
impl Account {
    fn parse(data: &[u8]) -> Result<Self> {
        check(data.len() > 101 && data.starts_with(b"ZWEB1"))?;
        let fvk: Zeroizing<[u8; 96]> = Zeroizing::new(data[5..101].try_into()?);
        let group = PublicKeyPackage::deserialize(&data[101..])?;
        check(group.has_even_y() && group.verifying_key().serialize()? == fvk[..32])?;
        let count = group.verifying_shares().len();
        check(
            (2..=32).contains(&count)
                && group
                    .min_signers()
                    .is_some_and(|t| t >= 2 && usize::from(t) <= count),
        )?;
        Ok(Self { group, fvk })
    }
    fn summary(&self) -> Result<V> {
        Ok(
            json!({"profile":"zweb.treasury.redpallas/1","groupKey":hex::encode(self.group.verifying_key().serialize()?),
 "threshold":self.group.min_signers(),"members":self.group.verifying_shares().len(),"vaultFingerprint":wallet::fingerprint(&self.fvk)?,
 "groupDigest":hash(&json!(hex::encode(self.group.serialize()?)))}),
        )
    }
}
fn member(path: &str) -> Result<(Account, KeyPackage)> {
    let b = read(path, 65536)?;
    let n = usize::from_be_bytes(b.get(..8).ok_or("header")?.try_into()?);
    check(n > 0 && n <= b.len() - 8)?;
    let share = KeyPackage::deserialize(&b[8..8 + n])?;
    let account = Account::parse(&b[8 + n..])?;
    check(
        share.verifying_key() == account.group.verifying_key()
            && Some(*share.min_signers()) == account.group.min_signers()
            && account.group.verifying_shares().get(share.identifier())
                == Some(share.verifying_share()),
    )?;
    Ok((account, share))
}
fn id_of(group: &PublicKeyPackage, id: &Id) -> Result<u16> {
    for n in 1..=group.verifying_shares().len() as u16 {
        if &Id::try_from(n)? == id {
            return Ok(n);
        }
    }
    Err("invalid member".into())
}
fn valid(v: &V) -> Result<()> {
    check(
        time::OffsetDateTime::parse(
            s(&v["expiresAt"])?,
            &time::format_description::well_known::Rfc3339,
        )? > time::OffsetDateTime::now_utc(),
    )
}
struct Job {
    plan: wallet::Plan,
    package: V,
    digest: String,
    session: String,
    raw: Zeroizing<Vec<u8>>,
}
fn review(a: &Account, p: &str, tx: &str) -> Result<Job> {
    let package: V = serde_json::from_slice(&read(p, 65536)?)?;
    valid(&package)?;
    let summary = a.summary()?;
    check(
        package["profile"] == "zweb.vault.payment/1"
            && package["network"] == "zcash:mainnet"
            && package["asset"] == "ZEC"
            && package["threshold"] == summary["threshold"]
            && package["groupKey"] == summary["groupKey"]
            && package["vaultFingerprint"] == summary["vaultFingerprint"],
    )?;
    for field in ["id", "realm", "vault", "policyDigest"] {
        check(!s(&package[field])?.is_empty())?;
    }
    let raw = read(tx, 4_194_304)?;
    let plan = wallet::inspect(&raw, &a.fvk)?;
    let mut external = plan.outputs.iter().filter(|o| !o.change);
    let o = external.next().ok_or("no recipient")?;
    let max = s(&package["maxFee"])?.parse::<u64>()?;
    check(
        external.next().is_none()
            && o.address == s(&package["recipient"])?
            && o.amount > 0
            && o.amount.to_string() == s(&package["amount"])?
            && max.to_string() == s(&package["maxFee"])?
            && plan.fee <= max
            && plan.expiry > 0
            && package["expiryHeight"] == plan.expiry
            && !plan.actions.is_empty()
            && plan.actions.len() <= 64,
    )?;
    let digest = hash(&package);
    let session = hash(&json!([
        "zweb.treasury.sign/1",
        digest,
        summary,
        hex::encode(Sha256::digest(&raw))
    ]));
    Ok(Job {
        plan,
        package,
        digest,
        session,
        raw,
    })
}
fn messages(a: &Account, j: &Job, m: &V, kind: &str) -> Result<BTreeMap<u16, V>> {
    let rows = roster(m, a.group.verifying_shares().len() as u16)?;
    check(rows.len() >= a.group.min_signers().ok_or("threshold")? as usize)?;
    for v in rows.values() {
        check(
            v["session"] == j.session
                && v[kind]
                    .as_array()
                    .is_some_and(|arr| arr.len() == j.plan.actions.len()),
        )?;
    }
    Ok(rows)
}
fn packages(a: &Account, j: &Job, commits: &V) -> Result<Vec<f::SigningPackage>> {
    let rows = messages(a, j, commits, "commitments")?;
    let mut bundle = Vec::new();
    for i in 0..j.plan.actions.len() {
        let mut map = BTreeMap::new();
        for (&n, v) in &rows {
            map.insert(
                Id::try_from(n)?,
                Commit::deserialize(&bytes(&v["commitments"][i])?)?,
            );
        }
        bundle.push(f::SigningPackage::new(map, &j.plan.sighash));
    }
    Ok(bundle)
}
fn sign(a: &Account, key: &KeyPackage, j: &Job, consent: &str, path: &str) -> Result<()> {
    check(j.digest == consent)?;
    valid(&j.package)?;
    let me = id_of(&a.group, key.identifier())?;
    let journal = Path::new(path)
        .parent()
        .ok_or("private directory")?
        .join(format!(
            ".signed-{me}-{}",
            j.digest.trim_start_matches("sha256:")
        ));
    check(!journal.try_exists()?)?;
    let mut nonces = Vec::new();
    let mut public = Vec::new();
    for _ in &j.plan.actions {
        let (nonce, c) = f::round1::commit(key.signing_share(), &mut OsRng);
        nonces.push(nonce);
        public.push(hex::encode(c.serialize()?));
    }
    let own = json!({"id":me,"session":j.session,"commitments":public});
    emit(&own)?;
    let all = line()?;
    check(messages(a, j, &all, "commitments")?.get(&me) == Some(&own))?;
    let pkgs = packages(a, j, &all)?;
    let mut shares = Vec::new();
    // ZIP 312 spend randomizers are fixed by the PCZT, not independently chosen
    // randomizers derived from the FROST commitments.
    for ((action, nonce), pkg) in j.plan.actions.iter().zip(nonces).zip(pkgs) {
        let alpha = f::rerandomized::Randomizer::deserialize(&action.alpha)?;
        #[allow(deprecated)]
        let sig = frost_rerandomized::sign::<f::PallasBlake2b512>(&pkg, &nonce, key, alpha)?;
        shares.push(hex::encode(sig.serialize()));
    }
    valid(&j.package)?;
    // Commit before releasing shares. A crash here fails closed.
    write(journal.to_str().ok_or("path")?, j.session.as_bytes())?;
    emit(&json!({"session":j.session,"id":me,"shares":shares}))
}
fn aggregate(a: &Account, j: &Job, commits: &V, sigs: &V, out: &str) -> Result<()> {
    let pkgs = packages(a, j, commits)?;
    let shares = messages(a, j, sigs, "shares")?;
    check(
        shares
            .keys()
            .eq(messages(a, j, commits, "commitments")?.keys()),
    )?;
    let mut signatures = vec![];
    for (i, (act, pkg)) in j.plan.actions.iter().zip(pkgs).enumerate() {
        let mut map = BTreeMap::new();
        for (&n, v) in &shares {
            map.insert(
                Id::try_from(n)?,
                Share::deserialize(&bytes(&v["shares"][i])?)?,
            );
        }
        let params = f::rerandomized::RandomizedParams::from_randomizer(
            a.group.verifying_key(),
            f::rerandomized::Randomizer::deserialize(&act.alpha)?,
        );
        check(params.randomized_verifying_key().serialize()? == act.rk)?;
        let sig = f::rerandomized::aggregate(&pkg, &map, &a.group, &params)?;
        signatures.push((
            act.index,
            sig.serialize()?.try_into().map_err(|_| "signature")?,
        ));
    }
    valid(&j.package)?;
    write(out, &wallet::apply(&j.raw, &a.fvk, &signatures)?)?;
    emit(&json!({"session":j.session,"digest":j.digest,"signed":true}))
}
fn run() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let args: Vec<_> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        ["dkg", me, t, n, path, view] => dkg(me.parse()?, t.parse()?, n.parse()?, path, view),
        ["verify-group", path] => emit(&Account::parse(&read(path, 65536)?)?.summary()?),
        ["export-incoming", path, out] => write(
            out,
            &Zeroizing::new(wallet::incoming(&Account::parse(&read(path, 65536)?)?.fvk)?)[..],
        ),
        ["export-view", path, out] => {
            write(out, Account::parse(&read(path, 65536)?)?.fvk.as_slice())
        }
        ["inspect", view, p, tx] => {
            let account = Account::parse(&read(view, 65536)?)?;
            let j = review(&account, p, tx)?;
            emit(
                &json!({"digest":j.digest,"session":j.session,"package":j.package,"fee":j.plan.fee.to_string(),"consensusBranchId":format!("{:08x}",j.plan.branch_id),"sighash":hex::encode(j.plan.sighash)}),
            )
        }
        ["sign", path, p, tx, consent] => {
            let (account, key) = member(path)?;
            let j = review(&account, p, tx)?;
            sign(&account, &key, &j, consent, path)
        }
        ["aggregate", view, p, tx, out] => {
            let a = Account::parse(&read(view, 65536)?)?;
            let j = review(&a, p, tx)?;
            aggregate(&a, &j, &line()?, &line()?, out)
        }
        _ => Err("usage".into()),
    }
}
fn main() {
    // Disable core dumps on supported Unix signer hosts.
    let limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &limit) } != 0 || run().is_err() {
        eprintln!(
            "Treasury operation rejected. Check private file permissions, trusted ceremony messages and approved payment terms. See crates/treasury/README.md."
        );
        std::process::exit(1)
    }
}
