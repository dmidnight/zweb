mod adoption;
mod assurance;
mod auth;
mod cases;
mod common;
mod custody;
mod dcx;
mod treasury;
mod disbursement;
mod market;
mod marketage;
mod marketpay;
mod contact;
mod dwn;
mod directory;
mod edge;
mod relay;
mod lease;
mod network;
mod delegation;
mod designer;
mod dispatch;
mod extensions;
mod federation;
mod formation;
mod founding;
mod governance;
mod http;
mod identity;
mod journal;
mod kernel;
mod links;
mod machine;
mod migration;
mod openid;
mod orchard;
mod organization;
mod portable;
mod resources;
mod storage;
mod suggest;
mod vault;
mod witness;
mod wire_codec;
mod work;
mod worker;
mod zebra;
use common::*;
use std::{env, fs};
fn setting(k: &str) -> String {
    env::var(k).unwrap_or_default()
}
fn database() -> Result<String> {
    let raw = setting("DATABASE_URL");
    let file = setting("WEB5_DB_PASSWORD_FILE");
    if !raw.is_empty() || file.is_empty() {
        return Ok(raw);
    }
    let pw = fs::read_to_string(file).map_err(|_| err(503, "Database password unavailable"))?;
    let mut url = url::Url::parse("postgresql://web5_app@db:5432/web5").unwrap();
    require(!pw.trim().is_empty(), "Missing database password")?;
    url.set_password(Some(pw.trim()))
        .map_err(|_| err(503, "Invalid database password"))?;
    Ok(url.to_string())
}
fn ready() -> Result<V> {
    let port = env::var("PORT")
        .unwrap_or_else(|_| "4180".into())
        .parse::<u16>()
        .map_err(|_| err(400, "Invalid PORT"))?;
    let result = reqwest::blocking::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(3))
        .build()
        .map_err(|_| err(503, "Health client"))?
        .get(format!("http://127.0.0.1:{port}/api/ready"))
        .send()
        .and_then(|r| r.error_for_status())
        .and_then(|r| r.json::<V>())
        .map_err(|_| err(503, "Not ready"))?;
    check(result["ready"] == true, 503, "Not ready")?;
    Ok(result)
}
fn load(path: &str) -> Result<V> {
    let content = fs::read(path).map_err(|_| err(400, "Cannot read export"))?;
    serde_json::from_slice(&content).map_err(|_| err(400, "Invalid JSON"))
}
fn run(args: &[String]) -> Result<V> {
    let a = |i: usize| args.get(i).map(String::as_str).unwrap_or_default();
    let dir = env::var_os("DATA_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(".local/wallet-pq"));
    let key = setting("WEB5_STORE_KEY");
    require(
        env::var_os("WEB5_STORE_KEY").is_none() || !key.is_empty(),
        "Empty storage key",
    )?;
    match (a(0), a(1)) {
 ("custody","check")|("check-custody","")=>custody::health()?,
 ("witness","check")|("check-witness","")=>witness::health()?,
 ("custody","history")=>return custody::history(a(2)),
 ("custody","rotate")=>return custody::rotate(a(2),a(3)),
 ("witness","pin")=>return Ok(json!({"pin":witness::pin()?})),
 ("witness","bootstrap")=>return witness::bootstrap(&load(a(2))?,a(3),a(4)),
 ("custody","")=>custody::serve()?,
 ("witness","")=>witness::serve()?,
 ("serve","")|("","")=>{
    if setting("WEB5_PRODUCTION")=="1"||setting("WEB5_REQUIRE_CUSTODY")=="1" {
      require(witness::enabled()&&(!setting("WEB5_CUSTODY_SOCKET").is_empty()||(!setting("WEB5_CUSTODY_URL").is_empty()&&!setting("WEB5_CUSTODY_PIN_FILE").is_empty())),"Production requires custody and witnessing")?;
    }
    if custody::enabled(){custody::health()?}
    if witness::enabled(){witness::health()?}
    let s=Store::open(&dir,&database()?,&key)?;
    s.update(|db|{if db.is_null(){*db=json!({"profile":"zweb.wallet/1"})}require(db["profile"]=="zweb.wallet/1","Incompatible wallet storage")})?;
    journal::recover(&s)?;
    http::serve(s.clone(),dir)?;
 }
 ("wire-digest",profile)=>{
    use std::io::Read;
    let mut bytes=Vec::new();
    std::io::stdin().take(1_048_577).read_to_end(&mut bytes).map_err(|_|err(400,"Read failed"))?;
    let digest=wire_codec::wire_digest(profile,&bytes).map_err(|e|err(400,e))?;
    return Ok(json!({"digest":digest}))
 }
 ("ready","")=>return ready(),
 ("settlement-check","")=>return zebra::settlement_check(),
 ("zcash-tip" | "zebra-tip","")=>return Ok(json!({"height":zebra::chain_tip()?})),
 ("keygen",_)=>return machine::keygen(Path::new(a(1))),
 ("prove-fragment",file)=>return assurance::prove_fragment(&load(file)?),
 ("runtime","")=>return Ok(json!({"runtime":RUNTIME})),
 ("verify",file)=>{
    let book=load(file)?;
    require(!a(2).is_empty()&&!a(3).is_empty(),"Provide a trusted key pin and head")?;
    kernel::verify(&book,a(2),a(3))?;
    if !a(4).is_empty(){witness::verify_witness(&book,a(4),a(3))?}
    let mut result=kernel::replay(&book)?;
    result["witnessVerified"]=json!(!a(4).is_empty());
    return Ok(result)
 },
 ("worker",_)=>return worker::cli(&args[1..]),
 ("dispatch",_)=>return dispatch::cli(&args[1..]),
 ("recovery",action @ ("backup"|"inspect"|"restore"))=>return storage::recover(action,Path::new(a(2)),&dir,&database()?,&key),
 (action @ ("backup"|"inspect"|"restore"),file)=>return storage::recover(action,Path::new(file),&dir,&database()?,&key),
 _=>return Err(err(400,
"zweb-node serve | custody | witness | ready | runtime | wire-digest PROFILE | verify | prove-fragment | worker | dispatch | keygen | recovery | zcash-tip | zebra-tip | settlement-check"))
 }
    Ok(json!({"ok":true}))
}
fn main() {
    match run(&env::args().skip(1).collect::<Vec<_>>()) {
        Ok(v) => println!("{v}"),
        Err(e) => {
            eprintln!("{}", e.message);
            std::process::exit(1)
        }
    }
}
