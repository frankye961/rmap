use super::reserve_probe_action;
use crate::model::active_probe::ProbeBudget;

#[test]
fn repeated_reservations_consume_the_shared_budget_until_its_limit() {
    let mut budget = ProbeBudget {
        max_actions: 3,
        action_used: 0,
    };
    for expected in 1..=3 {
        reserve_probe_action(&mut budget).unwrap();
        assert_eq!(budget.action_used, expected);
        assert_eq!(budget.max_actions, 3);
    }
    assert!(reserve_probe_action(&mut budget).is_err());
    assert_eq!(budget.action_used, 3);
}

#[test]
fn zero_exhausted_and_overused_budgets_are_rejected_without_mutation() {
    for (maximum, used) in [(0, 0), (1, 1), (2, 3)] {
        let mut budget = ProbeBudget {
            max_actions: maximum,
            action_used: used,
        };
        assert!(reserve_probe_action(&mut budget).is_err());
        assert_eq!(budget.action_used, used);
        assert_eq!(budget.max_actions, maximum);
    }
}

#[test]
fn final_representable_reservation_does_not_overflow() {
    let mut budget = ProbeBudget {
        max_actions: usize::MAX,
        action_used: usize::MAX - 1,
    };
    reserve_probe_action(&mut budget).unwrap();
    assert_eq!(budget.action_used, usize::MAX);
    assert!(reserve_probe_action(&mut budget).is_err());
    assert_eq!(budget.action_used, usize::MAX);
}
