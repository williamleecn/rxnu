//! Host integration tests for `drv-intel-e1000e` PCI match table & PCH `I219` detection (`tests/` only).

use drv_intel_e1000e::consts::*;
use drv_intel_e1000e::{is_intel_pch_lpt_i219, E1000E_MATCH_RULES};

#[test]
fn e1000e_match_table_covers_82574l_and_mainstream_pch_i217_i218_i219() {
    assert_eq!(E1000E_MATCH_RULES.len(), 16);
    assert!(!is_intel_pch_lpt_i219(E1000E_82574L_DEV_ID));
    assert!(!is_intel_pch_lpt_i219(E1000_82540EM_DEV_ID));
    assert!(is_intel_pch_lpt_i219(E1000E_I217_LM_DEV_ID));
    assert!(is_intel_pch_lpt_i219(E1000E_I218_V_DEV_ID));
    assert!(is_intel_pch_lpt_i219(E1000E_I219_V_SKL_DEV_ID));
    assert!(is_intel_pch_lpt_i219(E1000E_I219_LM_CML_DEV_ID));
    assert!(is_intel_pch_lpt_i219(E1000E_I219_V_ADL_DEV_ID));
}
