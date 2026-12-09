//! The shuffled probe order (lib.rs `probe_order`, 0.6.2): always a permutation of the plan, the
//! classical baseline first, the split PQ hello next to its same-size control, and every probe
//! seen in every position after the first over enough seeds.

use pqdoctor::{probe_hellos, probe_order, ProbeId};
use std::collections::HashSet;

#[test]
fn the_order_is_a_shuffle_with_the_baseline_first_and_the_control_paired() {
    let plan = probe_hellos(&None);
    let at = |id: ProbeId| plan.iter().position(|p| p.0 == id).unwrap();
    let mut seen: HashSet<Vec<usize>> = HashSet::new();
    let mut positions: Vec<HashSet<usize>> = vec![HashSet::new(); plan.len()];
    for seed in 0..2000u64 {
        let o = probe_order(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15));
        let mut sorted = o.clone();
        sorted.sort();
        assert_eq!(sorted, (0..plan.len()).collect::<Vec<_>>(), "a permutation: {o:?}");
        assert_eq!(o[0], at(ProbeId::Tls13Classical));
        let (s, c) = (o.iter().position(|i| *i == at(ProbeId::PqSplit)).unwrap(), o.iter().position(|i| *i == at(ProbeId::BigClassicalSplit)).unwrap());
        assert_eq!(s.abs_diff(c), 1, "split probe and control back to back: {o:?}");
        for (pos, i) in o.iter().enumerate() {
            positions[*i].insert(pos);
        }
        seen.insert(o);
    }
    assert!(seen.len() > 100, "orders vary: {}", seen.len());
    for (i, p) in positions.iter().enumerate().skip(1) {
        assert_eq!(p.len(), plan.len() - 1, "{:?} reaches every position after the first: {p:?}", plan[i].0);
    }
}
