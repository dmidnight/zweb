//! Live extensions run inside the same signed transaction. Their order is
//! consensus-sensitive: a scope check may reject a command handled further
//! down the chain. Never dispatch on the command prefix alone.
use crate::common::*;
use crate::{adoption, assurance, delegation, dispatch, links, migration, resources, work};

pub fn init(state: &mut V, user: &V, options: &V) -> Result<()> {
    delegation::init(state, user, options)?;
    assurance::init(state, user, options)?;
    links::init(state, user, options)?;
    resources::init(state, user, options)?;
    migration::init(state, user, options)?;
    adoption::init(state, user, options)?;
    dispatch::init(state, user, options)?;
    if options["selfManaged"] == true {
        state["designer"]["selfManagedOwner"] = user["id"].clone();
    }
    Ok(())
}

pub fn extra_actors(state: &V, now: &str) -> Result<V> {
    delegation::actors(state, now)
}

// This runs before the membership fast path as well as ordinary commands.
pub fn guard(state: &V, cmd: &V, ctx: &V) -> Result<()> {
    adoption::guard(state, cmd, ctx)?;
    assurance::guard(state, cmd, ctx)
}

pub fn apply(state: &mut V, cmd: &V, ctx: &V) -> Result<bool> {
    Ok(delegation::apply(state, cmd, ctx)?
        || assurance::apply(state, cmd, ctx)?
        || links::apply(state, cmd, ctx)?
        || resources::apply(state, cmd, ctx)?
        || migration::apply(state, cmd, ctx)?
        || adoption::apply(state, cmd, ctx)?
        || dispatch::apply(state, cmd, ctx)?)
}

pub fn after_apply(state: &mut V, cmd: &V, ctx: &V) -> Result<()> {
    delegation::after_apply(state, cmd, ctx)?;
    links::after_apply(state, cmd, ctx)?;
    resources::after_apply(state, cmd, ctx)?;
    dispatch::after_apply(state, cmd, ctx)?;
    let current = extra_actors(state, text(&ctx["now"]))?;
    work::fence_workers(&mut state["work"], &current)
}

pub fn validate_definition(state: &V, definition: &V) -> Result<()> {
    let nested = &definition["definition"];
    dispatch::validate_definition(state, if nested.is_null() { definition } else { nested })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn genesis_is_explicit_and_scoped() -> Result<()> {
        for mode in [json!(false), json!("true"), json!(true)] {
            let mut state = json!({"designer":{}});
            init(
                &mut state,
                &json!({"id":"founder"}),
                &json!({"realm":"new","selfManaged":mode}),
            )?;
            assert_eq!(
                state["designer"]["selfManagedOwner"] == "founder",
                mode == true
            );
            assert_eq!(state["adoption"]["realm"], "new");
            assert_eq!(
                state["dispatch"],
                json!({"realm":"new","routes":[],"outbox":[]})
            );
            assert_eq!(state["resources"]["accounts"], json!([]));
            assert_eq!(state["assurance"]["floor"], "standard");
            assert_eq!(state["delegation"]["grants"], json!([]));
            assert_eq!(state["migrations"]["batches"], json!([]));
            // Captured from the original v2 initializer. Adding a default
            // field or replacing an omitted property with null breaks replay.
            let expected = if mode == true {
                "sha256:55d8482bd17876ecd71028ffe75b111fbd26d46a51948b61a98cca9c6700255a"
            } else {
                "sha256:1e16b2d5df64d5ad0fcbec6768354457f81284620c16b81b9c7e823db8bab20a"
            };
            assert_eq!(hash(&state), expected);
        }
        Ok(())
    }
    #[test]
    fn sealed_writer_denies_membership_and_work() {
        let state = json!({"adoption":{"exit":{"status":"sealed"}}});
        for cmd in ["member.join", "work.claim", "adopt.cancel"] {
            assert!(guard(&state, &json!({"type":cmd}), &json!({})).is_err());
        }
    }
    #[test]
    fn removing_controller_fences_running_lease_once() -> Result<()> {
        let mut state = json!({
            "governance":{"actors":[],"inquiries":[]},
            "cases":{"items":[]},
            "delegation":{"grants":[{"id":"machine:x","controller":"departed",
                "issuer":"initial","expiresAt":"2027-02-01T00:00:00.000Z"}]},
            "work":{"missions":[{"tasks":[{"status":"running","fence":7,
                "lease":{"actor":"machine:x","provider":"local"}}]}]}
        });
        let ctx = json!({"now":"2027-01-01T00:00:00.000Z"});
        let cmd = json!({"type":"member.remove","userId":"departed"});
        after_apply(&mut state, &cmd, &ctx)?;
        after_apply(&mut state, &cmd, &ctx)?;
        let task = &state["work"]["missions"][0]["tasks"][0];
        assert_eq!(task["status"], "uncertain");
        assert_eq!(task["fence"], 8);
        assert_eq!(state["delegation"]["grants"][0]["revokedBy"], "policy");
        Ok(())
    }
    #[test]
    fn delivery_policy_covers_raw_and_wrapped_definitions() {
        let d = json!({"actions":[{"kind":"person","effect":"notice"}]});
        for definition in [&d, &json!({"definition":d})] {
            let mut state = json!({"dispatch":{"routes":[]}});
            assert!(validate_definition(&state, definition).is_err());
            state["dispatch"]["routes"] = json!([{"kind":"notice"}]);
            assert!(validate_definition(&state, definition).is_ok());
        }
    }
}
