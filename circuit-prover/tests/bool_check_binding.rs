//! A boolean check that is the first use of its input binds the checked operand to that input.

use std::panic::{AssertUnwindSafe, catch_unwind};

use p3_baby_bear::BabyBear;
use p3_circuit::ops::AluOpKind;
use p3_circuit::{Circuit, CircuitBuilder};
use p3_circuit_prover::batch_stark_prover::BatchStarkProver;
use p3_circuit_prover::{ConstraintProfile, config};
use p3_field::PrimeCharacteristicRing;

/// Checks that `x` is boolean before any other operation uses it, then computes `3 * x`.
fn first_use_circuit() -> Circuit<BabyBear> {
    let mut builder = CircuitBuilder::<BabyBear>::new();
    let x = builder.alloc_private_input("x");
    let three = builder.define_const(BabyBear::from_u8(3));
    builder.assert_bool(x);
    let _ = builder.mul(x, three);
    builder.build().unwrap()
}

/// Proves the circuit for `x`, with the operand column of the boolean check set to `operand`.
fn accepts(x: BabyBear, operand: BabyBear) -> bool {
    let circuit = first_use_circuit();
    let mut runner = circuit.runner();
    runner.set_private_inputs(&[x]).unwrap();
    let mut traces = runner.run().unwrap();
    let row = traces
        .alu_trace
        .op_kind
        .iter()
        .position(|kind| *kind == AluOpKind::BoolCheck)
        .unwrap();
    traces.alu_trace.values[row][0] = operand;

    let prepared = BatchStarkProver::new(config::baby_bear())
        .prepare_circuit::<BabyBear, 1>(&circuit, &[], &[], ConstraintProfile::Standard)
        .unwrap();
    // Debug builds may stop in the prover's own constraint check.
    catch_unwind(AssertUnwindSafe(|| {
        prepared
            .prove(&traces)
            .is_ok_and(|proof| prepared.verifier().verify(&proof, &[]).is_ok())
    }))
    .unwrap_or(false)
}

#[test]
fn boolean_inputs_are_accepted() {
    for x in [BabyBear::ZERO, BabyBear::ONE] {
        assert!(accepts(x, x));
    }
}

#[test]
fn an_operand_that_differs_from_its_input_is_rejected() {
    assert!(!accepts(BabyBear::from_u8(5), BabyBear::ONE));
    assert!(!accepts(BabyBear::ONE, BabyBear::ZERO));
}
