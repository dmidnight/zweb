//! Public offer transport only. Authentication and settlement policy belong to
//! the marketplace verifier. No received listing is cached or re-announced.
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::HashMap;

pub const MAX_RESPONSE: usize = 64 * 1024;
const MAX_OFFERS: usize = 256;
const MAX_ITEM: usize = 16 * 1024;
const MAX_PAGE: usize = 64;

pub fn provider_key(kind: &str) -> [u8; 32] {
    Sha256::new()
        .chain_update(b"zweb.market.offers.v1\0")
        .chain_update(kind.as_bytes())
        .finalize()
        .into()
}
pub fn valid(kind: &str) -> bool {
    kind.len() <= 96
        && kind
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':'))
}
fn kind(item: &Value) -> Option<&str> {
    item.get("credentialType")?
        .as_str()
        .filter(|k| !k.is_empty() && valid(k))
}

#[derive(Default)]
pub struct Catalog {
    rows: Vec<String>,
    indexes: HashMap<String, (Vec<usize>, usize)>,
}
impl Catalog {
    pub fn new(offers: Vec<Value>) -> Result<Self, String> {
        if offers.len() > MAX_OFFERS {
            return Err("too many public offers".into());
        }
        let mut catalog = Self::default();
        for (i, offer) in offers.into_iter().enumerate() {
            let k = kind(&offer).ok_or("invalid credential type")?;
            let body = offer.to_string();
            if body.len() > MAX_ITEM {
                return Err("public offer too large".into());
            }
            for key in [k, ""] {
                catalog.indexes.entry(key.to_owned()).or_default().0.push(i);
            }
            catalog.rows.push(body);
        }
        Ok(catalog)
    }
    pub fn topics(&self) -> impl Iterator<Item = &String> {
        self.indexes.keys()
    }
    // Round-robin for popular types. Bound serialized bytes, not just row count.
    pub fn page(&mut self, key: &str) -> String {
        let Some((ids, offset)) = self.indexes.get_mut(key) else {
            return "[]".into();
        };
        let mut body = String::from("[");
        for i in 0..ids.len().min(MAX_PAGE) {
            let row = &self.rows[ids[*offset]];
            if body.len() + row.len() + 2 > MAX_RESPONSE {
                break;
            }
            if i > 0 {
                body.push(',')
            }
            body.push_str(row);
            *offset = (*offset + 1) % ids.len();
        }
        body.push(']');
        body
    }
}

pub fn receive(key: &str, response: &str, out: &mut Vec<Value>) {
    if response.len() > MAX_RESPONSE {
        return;
    }
    let Ok(Value::Array(entries)) = serde_json::from_str(response) else {
        return;
    };
    if entries.len() > MAX_PAGE {
        return;
    }
    out.extend(entries.into_iter().filter(|v| {
        kind(v).is_some_and(|k| key.is_empty() || k == key) && v.to_string().len() <= MAX_ITEM
    }));
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn limits_and_domain_separation() {
        assert_ne!(provider_key("A"), crate::provider_key("A"));
        assert_ne!(provider_key("A"), provider_key(""));
        let row = json!({"credentialType":"EmailReceipt","proof":"x".repeat(12000)});
        let mut catalog = Catalog::new(
            (0..8)
                .map(|i| json!({"id":i,"credentialType":"EmailReceipt","proof":row["proof"]}))
                .collect(),
        )
        .unwrap();
        let mut items = vec![];
        let page = catalog.page("");
        assert!(page.len() <= MAX_RESPONSE);
        receive("Other", &page, &mut items);
        receive("", r#"[{},{"credentialType":"?"}]"#, &mut items);
        assert!(items.is_empty());
        receive("", &page, &mut items);
        assert_eq!(items.len(), 5);
        receive("", &catalog.page(""), &mut items);
        assert_eq!(items[5]["id"], 5);
        assert!(Catalog::new(vec![
            json!({"credentialType":"A","too":"x".repeat(MAX_ITEM)})
        ])
        .is_err());
        assert!(Catalog::new(vec![json!({}); MAX_OFFERS + 1]).is_err());
    }
}
