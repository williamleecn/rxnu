#![forbid(unsafe_code)]

//! Wave 42 Track 6 (Phase 304): Darwin 25 `LaunchConstraints` / `LWCR` evaluator tests.

use rxnu_launchd::launch_constraints_lwcr_eval_spec::*;

#[test]
fn evaluates_all_of_with_validation_category_and_entitlement() {
    let mut facts = LwcrFacts::with_category(CS_VALIDATION_CATEGORY_PLATFORM);
    facts.set_fact("signing-identifier", FactValue::Str("com.apple.rxnu".into()));
    facts.set_entitlement("com.apple.private.skip-library-validation", FactValue::Bool(true));

    let expr = ConstraintExpr::AllOf(vec![
        ConstraintExpr::ValidationCategory(CS_VALIDATION_CATEGORY_PLATFORM),
        ConstraintExpr::EqStr {
            fact: "signing-identifier".into(),
            value: "com.apple.rxnu".into(),
        },
        ConstraintExpr::EntitlementBool {
            key: "com.apple.private.skip-library-validation".into(),
            value: true,
        },
    ]);
    assert!(enforce_launch_constraint(LwcrConstraintKind::SelfConstraint, &expr, &facts, "ok").is_ok());
}

#[test]
fn evaluates_any_of_not_and_in_array() {
    let mut facts = LwcrFacts::with_category(CS_VALIDATION_CATEGORY_DEVELOPER_ID);
    facts.set_fact("team-identifier", FactValue::Str("TEAM123456".into()));
    facts.set_fact("is-debug", FactValue::Bool(false));

    let expr = ConstraintExpr::AllOf(vec![
        ConstraintExpr::AnyOf(vec![
            ConstraintExpr::ValidationCategory(CS_VALIDATION_CATEGORY_PLATFORM),
            ConstraintExpr::InArray {
                fact: "team-identifier".into(),
                allowed: vec![FactValue::Str("TEAM123456".into()), FactValue::Str("APPLE".into())],
            },
        ]),
        ConstraintExpr::Not(Box::new(ConstraintExpr::EqBool { fact: "is-debug".into(), value: true })),
    ]);
    assert_eq!(evaluate_lwcr_expr(&expr, &facts, 0), Ok(true));
}

#[test]
fn returns_typed_violation_diagnostics_for_parent_and_responsible() {
    let facts = LwcrFacts::with_category(CS_VALIDATION_CATEGORY_NONE);
    let expr = ConstraintExpr::ValidationCategory(CS_VALIDATION_CATEGORY_PLATFORM);

    assert_eq!(
        enforce_launch_constraint(LwcrConstraintKind::ParentConstraint, &expr, &facts, "untrusted parent"),
        Err(LwcrError::ParentConstraintViolation("untrusted parent".into()))
    );
    assert_eq!(
        enforce_launch_constraint(
            LwcrConstraintKind::ResponsibleConstraint,
            &expr,
            &facts,
            "untrusted responsible"
        ),
        Err(LwcrError::ResponsibleConstraintViolation("untrusted responsible".into()))
    );
}

#[test]
fn enforces_entitlement_string_and_eq_int() {
    let mut facts = LwcrFacts::with_category(CS_VALIDATION_CATEGORY_APP_STORE);
    facts.set_fact("min-version", FactValue::Int(25));
    facts.set_entitlement("application-identifier", FactValue::Str("ABC.com.example".into()));

    let expr = ConstraintExpr::AllOf(vec![
        ConstraintExpr::EqInt { fact: "min-version".into(), value: 25 },
        ConstraintExpr::EntitlementStr {
            key: "application-identifier".into(),
            value: "ABC.com.example".into(),
        },
    ]);
    assert_eq!(evaluate_lwcr_expr(&expr, &facts, 0), Ok(true));
}

#[test]
fn rejects_excessive_recursion_depth() {
    let facts = LwcrFacts::with_category(CS_VALIDATION_CATEGORY_PLATFORM);
    let mut expr = ConstraintExpr::ValidationCategory(CS_VALIDATION_CATEGORY_PLATFORM);
    for _ in 0..=MAX_LWCR_DEPTH + 1 {
        expr = ConstraintExpr::Not(Box::new(expr));
    }
    assert_eq!(evaluate_lwcr_expr(&expr, &facts, 0), Err(LwcrError::MaxDepthExceeded));
}
