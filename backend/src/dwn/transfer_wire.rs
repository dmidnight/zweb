//! Strict framing for transfer parts, which have a larger body allowance than
//! ordinary commands. The transfer handler verifies the ciphertexts and chain.
use super::{batch::strings, *};
use serde::Deserialize;

pub(crate) const PART_PATH: &str = "/api/dwn/transfer/part";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Part<'a> {
    transfer: &'a str,
    cursor: u64,
    // A terminal part must explicitly commit to null. deserialize_with makes
    // serde reject an omitted field even though its value is nullable.
    #[serde(borrow, deserialize_with = "Option::<&str>::deserialize")]
    next: Option<&'a str>,
    #[serde(default, deserialize_with = "strings")]
    write: Option<Vec<V>>,
    #[serde(default, deserialize_with = "strings")]
    delete: Option<Vec<V>>,
}

pub(crate) fn decode_part(bytes: &[u8]) -> Result<V> {
    // The derived struct decoder would also accept positional arrays.
    require(
        bytes.trim_ascii_start().first() == Some(&b'{'),
        "Expected a storage part object.",
    )?;
    let part: Part<'_> =
        serde_json::from_slice(bytes).map_err(|_| err(422, "Invalid storage transfer part."))?;
    require(
        part.transfer.len() == 43
            && part.cursor <= 9_007_199_254_740_991
            && part.next.is_none_or(|s| s.len() == 71),
        "Invalid storage transfer header.",
    )?;
    let (field, entries) = match (part.write, part.delete) {
        (Some(values), None) => ("write", values),
        (None, Some(values)) => ("delete", values),
        _ => return Err(err(422, "Specify exactly one storage action.")),
    };
    require(!entries.is_empty(), "Expected a non-empty storage part.")?;
    let mut input = json!({"transfer":part.transfer,"cursor":part.cursor,"next":part.next});
    input[field] = V::Array(entries);
    Ok(input)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_preserves_part_and_requires_explicit_chain_end() -> Result<()> {
        let transfer = token(32);
        let id = hash(&json!("record"));
        let first = json!({"transfer":transfer,"cursor":0,"next":id,"write":[b64(&[42; 80])]});
        let last = json!({"transfer":transfer,"cursor":1,"next":null,"delete":[id]});
        for part in [&first, &last] {
            assert_eq!(&decode_part(part.to_string().as_bytes())?, part);
            let missing = omit(part, &["next"]);
            assert!(decode_part(missing.to_string().as_bytes()).is_err());
        }
        let full = merge(&last, &json!({"delete":vec![&id;batch::MAX_ITEMS]}));
        assert_eq!(decode_part(full.to_string().as_bytes())?, full);
        Ok(())
    }

    #[test]
    fn decode_rejects_ambiguous_oversized_and_non_scalar_parts() {
        let transfer = token(32);
        let id = hash(&json!("record"));
        let valid = json!({"transfer":transfer,"cursor":0,"next":null,"delete":[id]});
        for fields in [
            json!({"transfer":null}),
            json!({"cursor":-1}),
            json!({"cursor":0.5}),
            json!({"cursor":9_007_199_254_740_992_u64}),
            json!({"next":false}),
            json!({"next":"x"}),
            json!({"approvalId":"surplus"}),
            json!({"write":[id]}),
            json!({"write":null}),
            json!({"delete":null}),
            json!({"delete":[]}),
            json!({"delete":[{"id":id}]}),
            json!({"delete":vec![&id;batch::MAX_ITEMS+1]}),
        ] {
            let bad = merge(&valid, &fields);
            assert!(decode_part(bad.to_string().as_bytes()).is_err());
        }
        for field in ["transfer", "cursor", "next", "delete"] {
            let repeated = format!(
                r#"{{"{field}":{},{}"#,
                valid[field],
                &valid.to_string()[1..]
            );
            assert!(decode_part(repeated.as_bytes()).is_err());
        }
        let positional = json!([transfer, 0, null, [id], null]);
        assert!(decode_part(positional.to_string().as_bytes()).is_err());
    }
}
