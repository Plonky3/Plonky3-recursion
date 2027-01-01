use alloc::string::String;
#[cfg(feature = "debugging")]
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use hashbrown::HashMap;
use p3_field::Field;
use strum::EnumCount;

use crate::ops::{
    NonPrimitivePreprocessedMap, NpoConfig, NpoTypeId, Op, PreprocessedWriter, PrimitiveOpType,
};
#[cfg(feature = "debugging")]
use crate::provenance::CircuitProvenance;
use crate::tables::{CircuitRunner, TraceGeneratorFn};
use crate::types::{ExprId, NonPrimitiveOpId, WitnessId};
use crate::{AggregationStatementLayout, AluOpKind, CircuitError, StatementSchema};

/// Preprocessed data for primitive and non-primitive operation tables.
///
/// The const generic `D` is the extension degree used for base-field index scaling.
/// A `WitnessId(n)` is stored as base-field index `n * D` in CTL lookup tuples.
#[derive(Debug)]
pub struct PreprocessedColumns<F, const D: usize> {
    pub primitive: Vec<Vec<F>>,
    /// Literal values of each `Op::Const` in the circuit, in the same order as
    /// `primitive[PrimitiveOpType::Const as usize]` records their indices.
    ///
    /// Kept separate from `primitive` because a constant's own value is not always
    /// base-embeddable (unlike an index): `F` may be a genuine extension field, and only
    /// consumers with a `BasedVectorSpace` bound can safely decompose it.
    pub const_values: Vec<F>,
    pub non_primitive: NonPrimitivePreprocessedMap<F>,
    /// Ext-field read counts per witness index (indexed by `WitnessId.0`).
    ///
    /// `ext_reads[i]` is the number of times `WitnessId(i)` is read by any table
    /// as an extension-field value. This is used by creator tables to set their
    /// signed multiplicity on the `WitnessChecks` bus.
    pub ext_reads: Vec<u32>,
    /// Legacy per-witness duplicate-output flags. A flag is set when any output
    /// occurrence of that witness is a reader; it does not identify the creator.
    pub dup_npo_outputs: HashMap<NpoTypeId, Vec<bool>>,
    /// Creator roles for each exposed NPO output occurrence, in operation emission
    /// order for each type, flattening exposed output groups and their limbs.
    ///
    /// Unlike the per-witness duplicate flags, this preserves the first creator
    /// when later outputs are connected to the same witness.
    pub npo_output_is_creator: HashMap<NpoTypeId, Vec<bool>>,
    /// WitnessId.0 values for all `Op::Hint` outputs in the circuit.
    ///
    /// A hint output is emitted by no AIR table, so it takes its `WitnessChecks` creator role
    /// from the first operation that uses it rather than from a table of its own.
    pub hint_output_wids: hashbrown::HashSet<u32>,
    /// WitnessId.0 values whose `WitnessChecks` creator is a coefficient lookup of an NPO row
    /// rather than a Const, Public, ALU or NPO output.
    ///
    /// An op that returns an [`crate::ops::NonPrimitiveExecutor::arbitrated_coeff_input_group`]
    /// registers one bus lookup per witness of that group. The first occurrence of a witness
    /// across all such rows creates it; every later one reads it. This set records the
    /// witnesses whose first occurrence won the creator role, so the prover-side preprocessor
    /// can replay the same decision per row.
    ///
    /// The set is not keyed by op type while the replay runs per table, so a witness must not
    /// appear in the arbitrated group of two different op types; a table replaying a creator
    /// it does not carry trips the preprocessor's own check.
    pub recompose_coeff_creator_wids: hashbrown::HashSet<u32>,
}

impl<F: PartialEq, const D: usize> PartialEq for PreprocessedColumns<F, D> {
    fn eq(&self, other: &Self) -> bool {
        self.primitive == other.primitive
            && self.const_values == other.const_values
            && self.ext_reads == other.ext_reads
            && self.non_primitive == other.non_primitive
            && self.dup_npo_outputs == other.dup_npo_outputs
            && self.npo_output_is_creator == other.npo_output_is_creator
            && self.hint_output_wids == other.hint_output_wids
            && self.recompose_coeff_creator_wids == other.recompose_coeff_creator_wids
    }
}

impl<F: Eq, const D: usize> Eq for PreprocessedColumns<F, D> {}

impl<F: Field + Clone, const D: usize> Clone for PreprocessedColumns<F, D> {
    fn clone(&self) -> Self {
        Self {
            primitive: self.primitive.clone(),
            const_values: self.const_values.clone(),
            non_primitive: self.non_primitive.clone(),
            ext_reads: self.ext_reads.clone(),
            dup_npo_outputs: self.dup_npo_outputs.clone(),
            npo_output_is_creator: self.npo_output_is_creator.clone(),
            hint_output_wids: self.hint_output_wids.clone(),
            recompose_coeff_creator_wids: self.recompose_coeff_creator_wids.clone(),
        }
    }
}

impl<F: Field, const D: usize> PreprocessedColumns<F, D> {
    /// Creates an empty [`PreprocessedColumns`] with one primitive entry per [`PrimitiveOpType`].
    pub fn new() -> Self {
        const { assert!(D >= 1, "extension degree must be at least 1") };
        Self {
            primitive: vec![vec![]; PrimitiveOpType::COUNT],
            const_values: Vec::new(),
            non_primitive: NonPrimitivePreprocessedMap::new(),
            ext_reads: Vec::new(),
            dup_npo_outputs: HashMap::new(),
            npo_output_is_creator: HashMap::new(),
            hint_output_wids: hashbrown::HashSet::new(),
            recompose_coeff_creator_wids: hashbrown::HashSet::new(),
        }
    }
}

impl<F: Field, const D: usize> PreprocessedWriter<F> for PreprocessedColumns<F, D> {
    fn witness_index_as_field(&self, wid: WitnessId) -> F {
        wid.base_field_index::<F, D>()
    }

    /// Increments the ext-field read count for each of the given witness indices.
    fn increment_ext_reads(&mut self, wids: &[WitnessId]) {
        for wid in wids {
            let idx = wid.0 as usize;
            if idx >= self.ext_reads.len() {
                self.ext_reads.resize(idx + 1, 0);
            }
            self.ext_reads[idx] += 1;
        }
    }

    /// Extends the preprocessed data of `op_type`'s non-primitive operation
    /// with `wids`'s witness indices (D-scaled). Does NOT increment ext-field read counts.
    ///
    /// Use this for non-primitive OUTPUTS: the table creates these witnesses on the
    /// `WitnessChecks` bus, so they are not readers. The `out_ctl` multiplicity is
    /// set separately by `get_airs_and_degrees_with_prep` based on `ext_reads`.
    fn register_non_primitive_output_index(&mut self, op_type: &NpoTypeId, wids: &[WitnessId]) {
        let entry = self.non_primitive.entry(op_type.clone()).or_default();
        let wids_field = wids.iter().map(|wid| wid.base_field_index::<F, D>());
        entry.extend(wids_field);
    }

    /// Extends the preprocessed data of `op_type`'s non-primitive operation
    /// with `wids`'s witness indices (D-scaled), and increments their ext-field read counts.
    ///
    /// Use this for non-primitive inputs that the table reads from the `WitnessChecks` bus.
    fn register_non_primitive_witness_reads(
        &mut self,
        op_type: &NpoTypeId,
        wids: &[WitnessId],
    ) -> Result<(), CircuitError> {
        let entry = self.non_primitive.entry(op_type.clone()).or_default();
        let wids_field = wids.iter().map(|wid| wid.base_field_index::<F, D>());
        entry.extend(wids_field);
        self.increment_ext_reads(wids);
        Ok(())
    }

    /// Extends the preprocessed data of `op_type`'s non-primitive operation with `values`.
    /// Does not update read counts.
    fn register_non_primitive_preprocessed_no_read(&mut self, op_type: &NpoTypeId, values: &[F]) {
        let entry = self.non_primitive.entry(op_type.clone()).or_default();
        entry.extend(values);
    }

    fn witness_extension_degree_slots(&self) -> usize {
        D
    }
}

impl<F: Field, const D: usize> Default for PreprocessedColumns<F, D> {
    fn default() -> Self {
        Self::new()
    }
}

/// Static circuit specification containing constraint system and metadata
///
/// This represents the compiled output of a `CircuitBuilder`. It contains:
/// - Primitive operations (add, multiply, subtract, constants, public inputs)
/// - Non-primitive operations (complex operations like MMCS verification)
/// - Public input metadata and witness table structure
///
/// The circuit is static and serializable. Use `.runner()` to create
/// a `CircuitRunner` for execution with specific input values.
#[derive(Debug)]
pub struct Circuit<F> {
    /// Number of witness table rows
    pub witness_count: u32,
    /// Operations in execution order (primitive + non-primitive).
    pub ops: Vec<Op<F>>,
    /// Public input witness indices
    pub public_rows: Vec<WitnessId>,
    /// Total number of public field elements
    pub public_flat_len: usize,
    /// Private input witness indices
    pub private_input_rows: Vec<WitnessId>,
    /// Total number of private input field elements
    pub private_flat_len: usize,
    /// Enabled non-primitive operation types with their respective configuration
    pub enabled_ops: HashMap<NpoTypeId, NpoConfig>,
    /// Expression to witness index map
    pub expr_to_widx: HashMap<ExprId, WitnessId>,
    /// Registered non-primitive trace generators.
    pub non_primitive_trace_generators: HashMap<NpoTypeId, TraceGeneratorFn<F>>,
    /// Sorted keys of `non_primitive_trace_generators` for deterministic iteration without sorting each run.
    pub non_primitive_trace_generator_order: Vec<NpoTypeId>,
    /// Tag to witness index mapping for probing values by name.
    pub tag_to_witness: HashMap<String, WitnessId>,
    /// Tag to non-primitive operation ID mapping.
    pub tag_to_op_id: HashMap<String, NonPrimitiveOpId>,
    /// After ALU deduplication, duplicate outputs are rewritten to canonical.
    /// This map is used by the runner to fill those slots.
    pub witness_rewrite: Option<HashMap<WitnessId, WitnessId>>,
    /// Builder snapshot metadata; absent for manually assembled circuits.
    #[cfg(feature = "debugging")]
    pub(crate) provenance: Option<Arc<CircuitProvenance>>,
    /// Library-issued marker and schema for the built-in Statement sink.
    pub(crate) statement_schema: Option<StatementSchema>,
    /// Checked left/right semantic boundary for an aggregation Statement sink.
    pub(crate) aggregation_statement_layout: Option<AggregationStatementLayout>,
    /// Canonical witnesses of the original typed exports (before extension normalization).
    pub(crate) statement_source_wids: Vec<WitnessId>,
    /// Coefficient-normalization operations mapped to the canonical witness they normalize.
    pub(crate) statement_normalization_sources: HashMap<NonPrimitiveOpId, WitnessId>,
}

impl<F: Field + Clone> Clone for Circuit<F> {
    fn clone(&self) -> Self {
        Self {
            witness_count: self.witness_count,
            ops: self.ops.clone(),
            public_rows: self.public_rows.clone(),
            public_flat_len: self.public_flat_len,
            private_input_rows: self.private_input_rows.clone(),
            private_flat_len: self.private_flat_len,
            enabled_ops: self.enabled_ops.clone(),
            expr_to_widx: self.expr_to_widx.clone(),
            non_primitive_trace_generators: self.non_primitive_trace_generators.clone(),
            non_primitive_trace_generator_order: self.non_primitive_trace_generator_order.clone(),
            tag_to_witness: self.tag_to_witness.clone(),
            tag_to_op_id: self.tag_to_op_id.clone(),
            witness_rewrite: self.witness_rewrite.clone(),
            #[cfg(feature = "debugging")]
            provenance: self.provenance.clone(),
            statement_schema: self.statement_schema.clone(),
            aggregation_statement_layout: self.aggregation_statement_layout.clone(),
            statement_source_wids: self.statement_source_wids.clone(),
            statement_normalization_sources: self.statement_normalization_sources.clone(),
        }
    }
}

impl<F: Field> Circuit<F> {
    /// Create a new circuit with the given witness count and expression to witness index map.
    pub fn new(witness_count: u32, expr_to_widx: HashMap<ExprId, WitnessId>) -> Self {
        Self {
            witness_count,
            ops: Vec::new(),
            public_rows: Vec::new(),
            public_flat_len: 0,
            private_input_rows: Vec::new(),
            private_flat_len: 0,
            enabled_ops: HashMap::new(),
            expr_to_widx,
            non_primitive_trace_generators: HashMap::new(),
            non_primitive_trace_generator_order: Vec::new(),
            tag_to_witness: HashMap::new(),
            tag_to_op_id: HashMap::new(),
            witness_rewrite: None,
            #[cfg(feature = "debugging")]
            provenance: None,
            statement_schema: None,
            aggregation_statement_layout: None,
            statement_source_wids: Vec::new(),
            statement_normalization_sources: HashMap::new(),
        }
    }

    /// Source metadata for the builder-produced compiled snapshot, if valid.
    ///
    /// A changed operation count invalidates this snapshot. Mutating public
    /// fields without changing the count can also invalidate it undetectably.
    #[cfg(feature = "debugging")]
    pub fn provenance(&self) -> Option<&CircuitProvenance> {
        self.provenance
            .as_deref()
            .filter(|source| source.operation_count() == self.ops.len())
    }

    /// Return the circuit's once-defined statement schema, including an empty schema.
    pub const fn statement_schema(&self) -> Option<&StatementSchema> {
        self.statement_schema.as_ref()
    }

    /// Return the checked semantic child boundary for an aggregation statement, when present.
    pub const fn aggregation_statement_layout(&self) -> Option<&AggregationStatementLayout> {
        self.aggregation_statement_layout.as_ref()
    }

    /// Generates preprocessed columns for all primitive operation types.
    ///
    /// Returns a [`PreprocessedColumns`] with one primitive entry per [`PrimitiveOpType`]:
    ///
    /// | Index | Operation | Column Layout                                                              | Width (per op) |
    /// |-------|-----------|----------------------------------------------------------------------------|----------------|
    /// | 0     | Const     | `[out_0, out_1, ...]` (D-scaled indices)                                   | 1              |
    /// | 1     | Public    | `[out_0, out_1, ...]` (D-scaled indices)                                   | 1              |
    /// | 2     | Alu       | `[sel_add_vs_mul, sel_bool, sel_muladd, sel_horner, a_idx, b_idx, c_idx, out_idx, a_state, b_is_creator, c_state, out_is_creator]` | 12 |
    ///
    /// Signed multiplicities are not stored here; they are computed in `get_airs_and_degrees_with_prep`
    /// using the `ext_reads` field, which tracks how many times each witness is read.
    ///
    /// Indices in CTL lookups are stored as `WitnessId(n) * D`; use `D = EF::DIMENSION` for extension field.
    pub fn generate_preprocessed_columns<const D: usize>(
        &self,
    ) -> Result<PreprocessedColumns<F, D>, CircuitError> {
        let mut preprocessed = PreprocessedColumns::<F, D>::new();

        // Track which witnesses have been defined (first-occurrence = creator).
        // Const and Public define their outputs first. ALU ops define their output (forward)
        // or their `b` operand (backward/sub encoding where `out` was already defined).
        let mut defined = vec![false; self.witness_count as usize];
        let mut independently_sourced_statement_wids = hashbrown::HashSet::new();
        let statement_source_wids: hashbrown::HashSet<u32> =
            self.statement_source_wids.iter().map(|wid| wid.0).collect();
        let mut statement_operations = 0usize;

        // Private input witness IDs: these get their bus creator role from the first
        // ALU op that uses them, rather than from a Public table row.
        let private_input_wids: hashbrown::HashSet<u32> =
            self.private_input_rows.iter().map(|w| w.0).collect();

        // Hint output witness IDs: like private inputs, they are not emitted by any AIR
        // table and must have their bus creator role assigned by the first ALU op that
        // uses them.  Collect them in a pre-pass so the main loop can check membership.
        //
        // Important: when `assert_zero(x)` connects a hint output to `ExprId::ZERO`, the
        // hint output alias gets WitnessId(0), which is the Const-defined zero. We must
        // exclude such Const/Public-defined WitnessIds so they are not treated as creators
        // by the Recompose table (which would double-create them alongside ConstAir).
        let const_public_wids: hashbrown::HashSet<u32> = self
            .ops
            .iter()
            .filter_map(|op| match op {
                Op::Const { out, .. } => Some(out.0),
                Op::Public { out, .. } => Some(out.0),
                _ => None,
            })
            .collect();
        preprocessed.hint_output_wids = self
            .ops
            .iter()
            .filter_map(|op| {
                if let Op::Hint { outputs, .. } = op {
                    Some(outputs.iter().map(|w| w.0))
                } else {
                    None
                }
            })
            .flatten()
            .filter(|wid| !const_public_wids.contains(wid))
            .collect();
        // Clone for use in the loop below; the original stays in `preprocessed` for the prover.
        let hint_output_wids = preprocessed.hint_output_wids.clone();

        // Process each primitive operation.
        for op in &self.ops {
            match op {
                // Const: creates the output witness value. Store D-scaled out index.
                // No ext_reads increment: Const is a creator, not a reader.
                Op::Const { out, val } => {
                    let idx = out.base_field_index::<F, D>();
                    preprocessed.primitive[PrimitiveOpType::Const as usize].push(idx);
                    preprocessed.const_values.push(*val);
                    let out_idx = out.0 as usize;
                    if out_idx >= defined.len() {
                        defined.resize(out_idx + 1, false);
                    }
                    defined[out_idx] = true;
                    independently_sourced_statement_wids.insert(out.0);
                }
                // Public: creates the output witness value. Store D-scaled out index.
                // No ext_reads increment: Public is a creator, not a reader.
                Op::Public { out, .. } => {
                    let idx = out.base_field_index::<F, D>();
                    preprocessed.primitive[PrimitiveOpType::Public as usize].push(idx);
                    let out_idx = out.0 as usize;
                    if out_idx >= defined.len() {
                        defined.resize(out_idx + 1, false);
                    }
                    defined[out_idx] = true;
                    independently_sourced_statement_wids.insert(out.0);
                }
                // Unified ALU operations with selectors for operation kind.
                //
                // Preprocessed per op (12 values, no multiplicities):
                // [sel_add_vs_mul, sel_bool, sel_muladd, sel_horner, a_idx, b_idx, c_idx, out_idx,
                //  a_state, b_is_creator, c_state, out_is_creator]
                //
                // a_state / c_state (3-valued):
                //   0 = skip (unconstrained, no bus contribution)
                //   1 = reader (defined by Const/Public/ALU/Poseidon2, bus receive)
                //   2 = creator (private input or hint output, first ALU use → bus send)
                //
                // b_is_creator / out_is_creator can both be set simultaneously when
                // b is a private input in the forward case.
                Op::Alu {
                    kind, a, b, c, out, ..
                } => {
                    let (sel_add_vs_mul, sel_bool, sel_muladd, sel_horner) = match kind {
                        AluOpKind::Add => (F::ONE, F::ZERO, F::ZERO, F::ZERO),
                        AluOpKind::Mul => (F::ZERO, F::ZERO, F::ZERO, F::ZERO),
                        AluOpKind::BoolCheck => (F::ZERO, F::ONE, F::ZERO, F::ZERO),
                        AluOpKind::MulAdd => (F::ZERO, F::ZERO, F::ONE, F::ZERO),
                        AluOpKind::HornerAcc => (F::ZERO, F::ZERO, F::ZERO, F::ONE),
                    };

                    let out_already_defined =
                        (out.0 as usize) < defined.len() && defined[out.0 as usize];
                    let b_already_defined = (b.0 as usize) < defined.len() && defined[b.0 as usize];

                    // 3-state for a and c:
                    //   0 = skip (not defined, not private/hint → unconstrained)
                    //   1 = reader (already defined by another table, or created by this row's `out`)
                    //   2 = creator (private input or hint output, first use → this row creates it)
                    //
                    // Guard: if the `out` slot is the creator for this op (!out_already_defined)
                    // and a (or c) aliases `out` (same WitnessId), a/c reads the value that `out`
                    // creates. This avoids double-creation and keeps the operand column tied to
                    // the witness. This happens in e.g. BoolCheck where a = c = out.
                    let a_defined = (a.0 as usize) < defined.len() && defined[a.0 as usize];
                    let a_aliased_by_out = !out_already_defined && a.0 == out.0;
                    let a_state: F = if a_defined || a_aliased_by_out {
                        F::ONE // reader
                    } else if private_input_wids.contains(&a.0) || hint_output_wids.contains(&a.0) {
                        F::TWO // creator (private input or hint output)
                    } else {
                        F::ZERO // skip
                    };

                    // `c` is absent for Add/Mul/BoolCheck. Do not use WitnessId(0) as a fake c:
                    // witness 0 may hold Const(0); treating it as c would set c_state = reader and
                    // duplicate WitnessChecks reads with b when assert_zero connects the sub result
                    // to ExprId::ZERO (b aliases witness 0).
                    let (c_wid, c_state) = c.as_ref().map_or((WitnessId(0), F::ZERO), |w| {
                        let c_defined = (w.0 as usize) < defined.len() && defined[w.0 as usize];
                        let c_aliased_by_out = !out_already_defined && w.0 == out.0;
                        let c_state = if c_defined || c_aliased_by_out {
                            F::ONE // reader
                        } else if private_input_wids.contains(&w.0)
                            || hint_output_wids.contains(&w.0)
                        {
                            F::TWO // creator (private input or hint output)
                        } else {
                            F::ZERO // skip
                        };
                        (*w, c_state)
                    });

                    // b and out creator flags (now independent).
                    // Private inputs can be b-creators even in the forward case.
                    let b_is_private_creator =
                        !b_already_defined && private_input_wids.contains(&b.0);
                    // A hint output or a private input in the `out` slot is a backward op: that
                    // value is given, so `b` is the witness this row solves for and takes the bus
                    // creator role (the given witness itself is still created via
                    // `out_is_creator`). A private input reaches the `out` slot when a `sub`
                    // whose minuend is a private input is the first ALU row to touch it — the
                    // lowering is `Add { a: subtrahend, b: difference, out: minuend }` — and
                    // without this the difference has no creator at all on the bus.
                    let out_is_backward = out_already_defined
                        || hint_output_wids.contains(&out.0)
                        || private_input_wids.contains(&out.0);
                    let out_is_creator = F::from_bool(!out_already_defined);
                    let b_is_creator =
                        F::from_bool(b_is_private_creator || out_is_backward && !b_already_defined);

                    preprocessed.primitive[PrimitiveOpType::Alu as usize].extend([
                        sel_add_vs_mul,
                        sel_bool,
                        sel_muladd,
                        sel_horner,
                        a.base_field_index::<F, D>(),
                        b.base_field_index::<F, D>(),
                        c_wid.base_field_index::<F, D>(),
                        out.base_field_index::<F, D>(),
                        a_state,
                        b_is_creator,
                        c_state,
                        out_is_creator,
                    ]);

                    // Build readers list — creators are excluded.
                    let mut readers = Vec::new();

                    // b: reader unless it's a creator (private or backward)
                    if b_is_creator == F::ZERO {
                        readers.push(*b);
                    }
                    // out: reader unless it's a creator
                    if out_is_creator == F::ZERO {
                        readers.push(*out);
                    }
                    if a_state == F::ONE {
                        readers.push(*a);
                    }
                    if c_state == F::ONE {
                        readers.push(c_wid);
                    }
                    preprocessed.increment_ext_reads(&readers);

                    // Mark new creators as defined.
                    if out_is_creator == F::ONE {
                        let out_idx = out.0 as usize;
                        if out_idx >= defined.len() {
                            defined.resize(out_idx + 1, false);
                        }
                        defined[out_idx] = true;
                        independently_sourced_statement_wids.insert(out.0);
                    }
                    if b_is_creator == F::ONE {
                        let b_idx = b.0 as usize;
                        if b_idx >= defined.len() {
                            defined.resize(b_idx + 1, false);
                        }
                        defined[b_idx] = true;
                        independently_sourced_statement_wids.insert(b.0);
                    }
                    if a_state == F::TWO {
                        let a_idx = a.0 as usize;
                        if a_idx >= defined.len() {
                            defined.resize(a_idx + 1, false);
                        }
                        defined[a_idx] = true;
                        independently_sourced_statement_wids.insert(a.0);
                    }
                    if c_state == F::TWO {
                        let c_idx = c_wid.0 as usize;
                        if c_idx >= defined.len() {
                            defined.resize(c_idx + 1, false);
                        }
                        defined[c_idx] = true;
                        independently_sourced_statement_wids.insert(c_wid.0);
                    }
                }
                Op::NonPrimitiveOpWithExecutor {
                    executor,
                    inputs,
                    outputs,
                    op_id,
                } => {
                    if *executor.op_type() == NpoTypeId::statement() {
                        statement_operations += 1;
                    }
                    executor.preprocess(inputs, outputs, &mut preprocessed)?;

                    // Track duplicate non-primitive outputs: first occurrence is a creator,
                    // subsequent occurrences are treated as readers on WitnessChecks.
                    let op_type = executor.op_type();
                    let n_exposed = executor.num_exposed_outputs().unwrap_or(outputs.len());
                    let normalizes_statement_source = self
                        .statement_normalization_sources
                        .get(op_id)
                        .is_some_and(|source| statement_source_wids.contains(&source.0));
                    if !normalizes_statement_source {
                        independently_sourced_statement_wids
                            .extend(outputs.iter().take(n_exposed).flatten().map(|wid| wid.0));
                        if let Some(group) = executor.arbitrated_coeff_input_group()
                            && let Some(coeffs) = inputs.get(group)
                        {
                            independently_sourced_statement_wids
                                .extend(coeffs.iter().map(|wid| wid.0));
                        }
                    }
                    for out_limb in outputs.iter().take(n_exposed) {
                        for wid in out_limb {
                            let wid_idx = wid.0 as usize;
                            let is_creator = !(wid_idx < defined.len() && defined[wid_idx]);
                            preprocessed
                                .npo_output_is_creator
                                .entry(op_type.clone())
                                .or_default()
                                .push(is_creator);
                            if !is_creator {
                                let dup = preprocessed
                                    .dup_npo_outputs
                                    .entry(op_type.clone())
                                    .or_default();
                                if wid_idx >= dup.len() {
                                    dup.resize(wid_idx + 1, false);
                                }
                                dup[wid_idx] = true;
                                preprocessed.increment_ext_reads(&[*wid]);
                            } else {
                                if wid_idx >= defined.len() {
                                    defined.resize(wid_idx + 1, false);
                                }
                                defined[wid_idx] = true;
                            }
                        }
                    }

                    // Same arbitration for an input group the table advertises one bus lookup
                    // per witness for: the first occurrence creates the witness, every later
                    // one reads it. A witness already defined elsewhere is always a reader.
                    if let Some(group) = executor.arbitrated_coeff_input_group()
                        && let Some(coeffs) = inputs.get(group)
                    {
                        for wid in coeffs {
                            let wid_idx = wid.0 as usize;
                            if wid_idx < defined.len() && defined[wid_idx] {
                                preprocessed.increment_ext_reads(&[*wid]);
                            } else {
                                if wid_idx >= defined.len() {
                                    defined.resize(wid_idx + 1, false);
                                }
                                defined[wid_idx] = true;
                                // Reaching here means the witness was undefined, and it is
                                // defined from here on, so this branch runs at most once per
                                // witness: the creator role lands on the first occurrence in
                                // emission order, which is the order the prover-side
                                // preprocessor replays the rows in. Which occurrence that is
                                // is not a prover choice either — the split is recorded in the
                                // preprocessed columns the verifier holds, and `prove` builds
                                // its AIR from those rather than from the submitted trace.
                                preprocessed.recompose_coeff_creator_wids.insert(wid.0);
                            }
                        }
                    }
                }
                Op::Hint { .. } => {
                    // Hints do not participate in preprocessed columns or table-backed ops.
                }
            }
        }

        // Ensure ext_reads covers at least all witnesses.
        let size = self.witness_count as usize;
        if preprocessed.ext_reads.len() < size {
            preprocessed.ext_reads.resize(size, 0);
        }

        match self.statement_schema.as_ref() {
            Some(schema) if schema.base_len() == 0 => {
                if statement_operations != 0 {
                    return Err(CircuitError::InvalidStatementConfiguration);
                }
            }
            Some(schema) => {
                let configured_schema = self
                    .enabled_ops
                    .get(&NpoTypeId::statement())
                    .and_then(|config| {
                        config.downcast_ref::<crate::ops::statement::StatementConfig>()
                    })
                    .map(|config| &config.schema);
                if statement_operations != 1 || configured_schema != Some(schema) {
                    return Err(CircuitError::InvalidStatementConfiguration);
                }
                for (export_index, &witness_id) in self.statement_source_wids.iter().enumerate() {
                    if !independently_sourced_statement_wids.contains(&witness_id.0) {
                        return Err(CircuitError::UnsourcedStatementExport {
                            export_index,
                            witness_id,
                        });
                    }
                }
            }
            None => {
                if statement_operations != 0 {
                    return Err(CircuitError::InvalidStatementConfiguration);
                }
            }
        }

        // Safety: every private input must have been claimed as a creator by some ALU op,
        // or the WitnessChecks bus would be unbalanced.
        for &wid in &self.private_input_rows {
            if !defined[wid.0 as usize] {
                return Err(CircuitError::UnclaimedPrivateInput { witness_id: wid });
            }
        }

        Ok(preprocessed)
    }
}

impl<F: Field> Circuit<F> {
    /// Create a circuit runner for execution and trace generation.
    pub fn runner(&self) -> CircuitRunner<'_, F> {
        CircuitRunner::new(self)
    }
}

#[cfg(test)]
mod tests {
    use alloc::boxed::Box;
    use alloc::sync::Arc;
    use alloc::vec;

    use hashbrown::HashMap;
    use p3_test_utils::baby_bear_params::{BabyBear, PrimeCharacteristicRing};
    use strum::EnumCount;

    use super::*;
    use crate::ops::PrimitiveOpType;
    use crate::types::WitnessId;

    type F = BabyBear;

    fn make_circuit(ops: Vec<Op<F>>) -> Circuit<F> {
        let mut circuit = Circuit::new(0, HashMap::new());
        circuit.ops = ops;
        circuit
    }

    /// A `recompose/coeff` op over `wids`, writing `out`.
    fn coeff_recompose(wids: &[WitnessId], out: WitnessId) -> Op<F> {
        Op::NonPrimitiveOpWithExecutor {
            inputs: vec![wids.to_vec()],
            outputs: vec![vec![out]],
            executor: Box::new(crate::ops::recompose::RecomposeExecutor::new(
                wids.len(),
                Arc::new(|_: &[F]| F::ZERO),
                NpoTypeId::recompose_with_coeff_lookups(),
                true,
            )),
            op_id: crate::types::NonPrimitiveOpId(0),
        }
    }

    /// A coefficient that two `recompose/coeff` rows share is created once and read once, and a
    /// coefficient another table already created is only read.
    ///
    /// This is what lets the same witness be the output of one row's unpacking and an input of a
    /// later row's packing — the shape the challenger's sponge state cycles through. Creating it
    /// twice, or leaving the second occurrence inert, unbalances the `WitnessChecks` bus or
    /// leaves the witness tied to nothing.
    #[test]
    fn a_shared_coefficient_is_created_by_its_first_occurrence_only() {
        let mut circuit: Circuit<F> = make_circuit(vec![
            Op::Const {
                val: F::ZERO,
                out: WitnessId(0),
            },
            coeff_recompose(&[WitnessId(1), WitnessId(2)], WitnessId(3)),
            coeff_recompose(&[WitnessId(1), WitnessId(0)], WitnessId(4)),
        ]);
        circuit.witness_count = 5;
        let prep = circuit.generate_preprocessed_columns::<2>().unwrap();

        assert_eq!(
            prep.recompose_coeff_creator_wids,
            [1, 2].into_iter().collect::<hashbrown::HashSet<u32>>(),
            "only the coefficients no earlier op defined take the creator role"
        );
        assert_eq!(
            prep.ext_reads,
            vec![1, 1, 0, 0, 0],
            "the second occurrence of a coefficient, and one the Const table created, are reads"
        );
    }

    /// A `sub` whose minuend is a private input solves for the difference, so the row must take
    /// the difference's `WitnessChecks` creator role.
    ///
    /// `sub(minuend, subtrahend)` lowers to `Add { a: subtrahend, b: difference, out: minuend }`.
    /// A private input's value is supplied before execution, so the unknown this row solves for
    /// is `b` — exactly as when a hint output sits in the `out` slot. Reading `b` instead would
    /// leave the difference with no creator anywhere (nothing else produces it), the bus
    /// unbalanced, and the circuit unprovable.
    #[test]
    fn a_sub_on_a_private_minuend_creates_the_difference() {
        let mut circuit: Circuit<F> = make_circuit(vec![
            Op::add(WitnessId(1), WitnessId(2), WitnessId(0)),
            Op::mul(WitnessId(2), WitnessId(2), WitnessId(3)),
        ]);
        circuit.witness_count = 4;
        circuit.private_input_rows = vec![WitnessId(0), WitnessId(1)];
        let prep = circuit.generate_preprocessed_columns::<1>().unwrap();

        let alu = &prep.primitive[PrimitiveOpType::Alu as usize];
        let (b_is_creator, out_is_creator) = (alu[9], alu[11]);
        assert_eq!(
            (b_is_creator, out_is_creator),
            (F::ONE, F::ONE),
            "the row creates both the private minuend and the difference it solves for"
        );
        // Second ALU row (12 columns per row), `a_state` slot: the following `mul`'s view of the
        // difference. `F::ONE` is "defined, so read it"; a row that had left the difference
        // undefined would put `F::ZERO` here — skip — and the value would be tied to nothing.
        assert_eq!(
            alu[20],
            F::ONE,
            "the difference the `sub` row created is a defined value the following `mul` reads"
        );
        assert_eq!(
            prep.ext_reads,
            vec![0, 0, 2, 0],
            "the difference accounts for every read in the circuit; neither private input is \
             read anywhere"
        );
    }

    /// `const_values` must record each constant's literal value, in the same order as
    /// `primitive[Const]` records its index — a later consumer zips the two to bind each
    /// constant's value into its preprocessed row.
    #[test]
    fn const_values_track_the_circuits_compile_time_constants() {
        let ops = vec![
            Op::Const {
                out: WitnessId(0),
                val: F::from_u64(42),
            },
            Op::Public {
                out: WitnessId(1),
                public_pos: 0,
            },
            Op::Const {
                out: WitnessId(2),
                val: F::from_u64(7),
            },
        ];
        let circuit = make_circuit(ops);
        let prep = circuit.generate_preprocessed_columns::<1>().unwrap();

        assert_eq!(
            prep.const_values,
            vec![F::from_u64(42), F::from_u64(7)],
            "const_values must record each constant's literal value, in op order"
        );
    }

    #[test]
    fn test_empty_circuit() {
        let mut circuit: Circuit<F> = make_circuit(vec![]);
        circuit.witness_count = 1;
        let result = circuit.generate_preprocessed_columns::<1>().unwrap();

        assert_eq!(
            result,
            PreprocessedColumns {
                primitive: vec![vec![]; PrimitiveOpType::COUNT],
                const_values: vec![],
                non_primitive: HashMap::new(),
                ext_reads: vec![0],
                dup_npo_outputs: HashMap::new(),
                npo_output_is_creator: HashMap::new(),
                hint_output_wids: hashbrown::HashSet::new(),
                recompose_coeff_creator_wids: hashbrown::HashSet::new(),
            }
        );
    }

    #[test]
    fn test_mixed_operations() {
        // Test covering various operation types and behaviors:
        // - Each operation type populates its correct column
        // - ext_reads tracks ALU input reads correctly
        // - Column data preserves operation order
        let ops = vec![
            Op::Const {
                out: WitnessId(0),
                val: F::from_u64(100),
            },
            Op::Public {
                out: WitnessId(1),
                public_pos: 0,
            },
            Op::Const {
                out: WitnessId(2),
                val: F::from_u64(200),
            },
            Op::add(WitnessId(0), WitnessId(1), WitnessId(3)),
            Op::add(WitnessId(3), WitnessId(2), WitnessId(4)),
            Op::mul(WitnessId(4), WitnessId(2), WitnessId(5)),
        ];

        let circuit = make_circuit(ops);
        let result = circuit.generate_preprocessed_columns::<1>().unwrap();

        let f = F::from_u32;
        assert_eq!(
            result,
            PreprocessedColumns {
                primitive: vec![
                    // Const: D-scaled output indices
                    vec![F::ZERO, f(2)],
                    // Public: D-scaled output index
                    vec![f(1)],
                    // ALU: [sel_add_vs_mul, sel_bool, sel_muladd, sel_horner, a, b, c, out,
                    //       a_state, b_is_creator, c_state, out_is_creator] per op
                    vec![
                        // add(0, 1, 3): forward, a=0(defined), no c limb
                        F::ONE,
                        F::ZERO,
                        F::ZERO,
                        F::ZERO,
                        F::ZERO,
                        f(1),
                        F::ZERO,
                        f(3),
                        F::ONE,
                        F::ZERO,
                        F::ZERO,
                        F::ONE,
                        // add(3, 2, 4): forward, a=3(defined), no c limb
                        F::ONE,
                        F::ZERO,
                        F::ZERO,
                        F::ZERO,
                        f(3),
                        f(2),
                        F::ZERO,
                        f(4),
                        F::ONE,
                        F::ZERO,
                        F::ZERO,
                        F::ONE,
                        // mul(4, 2, 5): forward, a=4(defined), no c limb
                        F::ZERO,
                        F::ZERO,
                        F::ZERO,
                        F::ZERO,
                        f(4),
                        f(2),
                        F::ZERO,
                        f(5),
                        F::ONE,
                        F::ZERO,
                        F::ZERO,
                        F::ONE,
                    ],
                ],
                const_values: vec![F::from_u64(100), F::from_u64(200)],
                non_primitive: HashMap::new(),
                // ext_reads: op1 reads a=0,b=1; op2 reads a=3,b=2; op3 reads a=4,b=2
                ext_reads: vec![1, 1, 2, 1, 1],
                dup_npo_outputs: HashMap::new(),
                npo_output_is_creator: HashMap::new(),
                hint_output_wids: hashbrown::HashSet::new(),
                recompose_coeff_creator_wids: hashbrown::HashSet::new(),
            }
        );
    }

    #[test]
    fn test_input_indices_contribute_to_ext_reads() {
        // Ensures input indices are tracked for ext_reads
        // add(0, 15, 5): a=0 (undefined, not private/hint → a_state=skip), no c limb
        // Only b=15 is counted (always a reader in forward case).
        let ops = vec![Op::add(
            WitnessId(0),
            WitnessId(15), // Highest index is an input, not output
            WitnessId(5),
        )];

        let mut circuit = make_circuit(ops);
        circuit.witness_count = 16;
        let result = circuit.generate_preprocessed_columns::<1>().unwrap();

        let f = F::from_u32;
        assert_eq!(
            result,
            PreprocessedColumns {
                primitive: vec![
                    vec![],
                    vec![],
                    // add(0, 15, 5): forward, a undefined, c undefined
                    vec![
                        F::ONE,
                        F::ZERO,
                        F::ZERO,
                        F::ZERO,
                        F::ZERO,
                        f(15),
                        F::ZERO,
                        f(5),
                        F::ZERO,
                        F::ZERO,
                        F::ZERO,
                        F::ONE,
                    ],
                ],
                const_values: vec![],
                non_primitive: HashMap::new(),
                //                    0  1  2  3  4  5  6  7  8  9 10 11 12 13 14 15
                ext_reads: vec![0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
                dup_npo_outputs: HashMap::new(),
                npo_output_is_creator: HashMap::new(),
                hint_output_wids: hashbrown::HashSet::new(),
                recompose_coeff_creator_wids: hashbrown::HashSet::new(),
            }
        );
    }

    /// An operand that aliases the `out` its own row creates is a reader of that witness, so its
    /// column stays tied to the value on the `WitnessChecks` bus.
    #[test]
    fn an_operand_aliasing_a_created_out_reads_it() {
        let ops = vec![
            Op::Const {
                out: WitnessId(0),
                val: F::ZERO,
            },
            Op::Alu {
                kind: AluOpKind::BoolCheck,
                a: WitnessId(1),
                b: WitnessId(0),
                c: Some(WitnessId(1)),
                out: WitnessId(1),
                intermediate_out: None,
            },
        ];
        let mut circuit = make_circuit(ops);
        circuit.witness_count = 2;
        circuit.private_input_rows = vec![WitnessId(1)];

        let result = circuit.generate_preprocessed_columns::<1>().unwrap();
        let alu = &result.primitive[PrimitiveOpType::Alu as usize];
        let (a_state, c_state, out_is_creator) = (alu[8], alu[10], alu[11]);
        assert_eq!(a_state, F::ONE);
        assert_eq!(c_state, F::ONE);
        assert_eq!(out_is_creator, F::ONE);
        // `a` and `c` each read witness 1 once.
        assert_eq!(result.ext_reads[1], 2);
    }

    #[test]
    fn test_muladd_operation() {
        // Test the MulAdd operation preprocessed format: 3*5+7=22
        let ops = vec![
            Op::Const {
                out: WitnessId(0),
                val: F::from_u64(3),
            },
            Op::Const {
                out: WitnessId(1),
                val: F::from_u64(5),
            },
            Op::Const {
                out: WitnessId(2),
                val: F::from_u64(7),
            },
            Op::mul_add(WitnessId(0), WitnessId(1), WitnessId(2), WitnessId(3)),
        ];

        let circuit = make_circuit(ops);
        let result = circuit.generate_preprocessed_columns::<1>().unwrap();

        let f = F::from_u32;
        assert_eq!(
            result,
            PreprocessedColumns {
                primitive: vec![
                    // Const: D-scaled output indices
                    vec![F::ZERO, f(1), f(2)],
                    // Public: none
                    vec![],
                    // ALU: mul_add(0, 1, 2, 3) forward, a=0(defined), c=2(defined)
                    vec![
                        F::ZERO,
                        F::ZERO,
                        F::ONE,
                        F::ZERO,
                        F::ZERO,
                        f(1),
                        f(2),
                        f(3),
                        F::ONE,
                        F::ZERO,
                        F::ONE,
                        F::ONE,
                    ],
                ],
                const_values: vec![F::from_u64(3), F::from_u64(5), F::from_u64(7)],
                non_primitive: HashMap::new(),
                // ext_reads: 0(a)=1, 1(b)=1, 2(c)=1
                ext_reads: vec![1, 1, 1],
                dup_npo_outputs: HashMap::new(),
                npo_output_is_creator: HashMap::new(),
                hint_output_wids: hashbrown::HashSet::new(),
                recompose_coeff_creator_wids: hashbrown::HashSet::new(),
            }
        );
    }
}
