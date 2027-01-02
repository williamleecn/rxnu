#![forbid(unsafe_code)]

//! Darwin 25 Lightweight Code Requirements (`LWCR` / `LaunchConstraints`) recursive
//! AND/OR/NOT fact-tree policy evaluator.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

pub const MAX_LWCR_DEPTH: usize = 16;

// CS_VALIDATION_CATEGORY_* constants.
pub const CS_VALIDATION_CATEGORY_INVALID: u32 = 0;
pub const CS_VALIDATION_CATEGORY_PLATFORM: u32 = 1;
pub const CS_VALIDATION_CATEGORY_TESTFLIGHT: u32 = 2;
pub const CS_VALIDATION_CATEGORY_DEVELOPMENT: u32 = 3;
pub const CS_VALIDATION_CATEGORY_APP_STORE: u32 = 4;
pub const CS_VALIDATION_CATEGORY_ENTERPRISE: u32 = 5;
pub const CS_VALIDATION_CATEGORY_DEVELOPER_ID: u32 = 6;
pub const CS_VALIDATION_CATEGORY_LOCAL_SIGNING: u32 = 7;
pub const CS_VALIDATION_CATEGORY_ROSETTA: u32 = 8;
pub const CS_VALIDATION_CATEGORY_OOPJIT: u32 = 9;
pub const CS_VALIDATION_CATEGORY_NONE: u32 = 10;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FactValue {
    Bool(bool),
    Int(i64),
    Str(String),
}

#[derive(Debug, Clone, Default)]
pub struct LwcrFacts {
    pub validation_category: u32,
    pub facts: BTreeMap<String, FactValue>,
    pub entitlements: BTreeMap<String, FactValue>,
}

impl LwcrFacts {
    pub fn with_category(validation_category: u32) -> Self {
        Self {
            validation_category,
            facts: BTreeMap::new(),
            entitlements: BTreeMap::new(),
        }
    }

    pub fn set_fact(&mut self, key: &str, value: FactValue) {
        self.facts.insert(String::from(key), value);
    }

    pub fn set_entitlement(&mut self, key: &str, value: FactValue) {
        self.entitlements.insert(String::from(key), value);
    }
}

/// Typed recursive boolean LWCR constraint AST.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConstraintExpr {
    AllOf(Vec<ConstraintExpr>),
    AnyOf(Vec<ConstraintExpr>),
    Not(Box<ConstraintExpr>),
    InArray { fact: String, allowed: Vec<FactValue> },
    EqBool { fact: String, value: bool },
    EqInt { fact: String, value: i64 },
    EqStr { fact: String, value: String },
    EntitlementBool { key: String, value: bool },
    EntitlementStr { key: String, value: String },
    ValidationCategory(u32),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LwcrConstraintKind {
    SelfConstraint,
    ParentConstraint,
    ResponsibleConstraint,
    LibraryValidation,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LwcrError {
    MaxDepthExceeded,
    SelfConstraintViolation(String),
    ParentConstraintViolation(String),
    ResponsibleConstraintViolation(String),
    LibraryValidationViolation(String),
}

/// Evaluates a single `ConstraintExpr` against `facts` with bounded recursion depth.
pub fn evaluate_lwcr_expr(
    expr: &ConstraintExpr,
    facts: &LwcrFacts,
    depth: usize,
) -> Result<bool, LwcrError> {
    if depth > MAX_LWCR_DEPTH {
        return Err(LwcrError::MaxDepthExceeded);
    }
    match expr {
        ConstraintExpr::AllOf(list) => {
            for item in list {
                if !evaluate_lwcr_expr(item, facts, depth + 1)? {
                    return Ok(false);
                }
            }
            Ok(true)
        }
        ConstraintExpr::AnyOf(list) => {
            for item in list {
                if evaluate_lwcr_expr(item, facts, depth + 1)? {
                    return Ok(true);
                }
            }
            Ok(false)
        }
        ConstraintExpr::Not(inner) => Ok(!evaluate_lwcr_expr(inner, facts, depth + 1)?),
        ConstraintExpr::InArray { fact, allowed } => match facts.facts.get(fact) {
            Some(v) => Ok(allowed.iter().any(|a| a == v)),
            None => Ok(false),
        },
        ConstraintExpr::EqBool { fact, value } => {
            Ok(matches!(facts.facts.get(fact), Some(FactValue::Bool(b)) if b == value))
        }
        ConstraintExpr::EqInt { fact, value } => {
            Ok(matches!(facts.facts.get(fact), Some(FactValue::Int(i)) if i == value))
        }
        ConstraintExpr::EqStr { fact, value } => {
            Ok(matches!(facts.facts.get(fact), Some(FactValue::Str(s)) if s == value))
        }
        ConstraintExpr::EntitlementBool { key, value } => {
            Ok(matches!(facts.entitlements.get(key), Some(FactValue::Bool(b)) if b == value))
        }
        ConstraintExpr::EntitlementStr { key, value } => {
            Ok(matches!(facts.entitlements.get(key), Some(FactValue::Str(s)) if s == value))
        }
        ConstraintExpr::ValidationCategory(cat) => Ok(facts.validation_category == *cat),
    }
}

/// Evaluates a named LaunchConstraint category and returns a typed violation diagnostic on failure.
pub fn enforce_launch_constraint(
    kind: LwcrConstraintKind,
    expr: &ConstraintExpr,
    facts: &LwcrFacts,
    reason: &str,
) -> Result<(), LwcrError> {
    if evaluate_lwcr_expr(expr, facts, 0)? {
        Ok(())
    } else {
        let msg = String::from(reason);
        Err(match kind {
            LwcrConstraintKind::SelfConstraint => LwcrError::SelfConstraintViolation(msg),
            LwcrConstraintKind::ParentConstraint => LwcrError::ParentConstraintViolation(msg),
            LwcrConstraintKind::ResponsibleConstraint => LwcrError::ResponsibleConstraintViolation(msg),
            LwcrConstraintKind::LibraryValidation => LwcrError::LibraryValidationViolation(msg),
        })
    }
}
