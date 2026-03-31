// SPDX-License-Identifier: Apache-2.0

//! 3D fee market types and base fee adjustment
//!
//! Three independent fee dimensions (bandwidth, storage, CPU), each with
//! an EIP-1559-style base fee that adjusts per block. Base fees are burned.
//! Miners receive only the priority fee (over bandwidth)

/// Initial base fee at fork activation (8 satoshis per unit)
///
/// Must be >= 8 so the EIP-1559 adjustment formula (delta = base/8) can
/// produce a non-zero delta. Values below 8 get stuck due to integer
/// division flooring to zero
pub const INITIAL_BASE_FEE: u64 = 8;

/// Base fees for the three dimensions (in satoshis per unit)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BaseFees {
	/// Base fee per byte of bandwidth
	pub bandwidth: u64,
	/// Base fee per net UTXO created
	pub storage: u64,
	/// Base fee per CPU cost unit
	pub cpu: u64,
}

impl BaseFees {
	/// Initial base fees at fork activation
	pub const fn initial() -> Self {
		Self {
			bandwidth: INITIAL_BASE_FEE,
			storage: INITIAL_BASE_FEE,
			cpu: INITIAL_BASE_FEE,
		}
	}
}

/// Block-level usage across three dimensions (excluding coinbase)
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BlockUsage {
	/// Total serialized size of non-coinbase transactions
	pub bandwidth: u64,
	/// Total net UTXO creation across non-coinbase transactions
	pub storage: u64,
	/// Total CPU cost across non-coinbase transactions
	pub cpu: u64,
}

/// Max and target limits for each dimension
#[derive(Debug, Clone, Copy)]
pub struct DimensionLimits {
	/// Maximum bandwidth per block (bytes)
	pub bandwidth_max: u64,
	/// Maximum net UTXO creation per block
	pub storage_max: u64,
	/// Maximum CPU cost per block
	pub cpu_max: u64,
}

impl DimensionLimits {
	/// Consensus dimension limits for V2 blocks
	///
	/// These are consensus-critical parameters: changing them changes
	/// which blocks are valid
	pub const fn v2_genesis() -> Self {
		Self {
			bandwidth_max: 8_000_000,
			storage_max: 1_000,
			cpu_max: 100_000,
		}
	}
}

/// Fee breakdown for a single transaction
#[derive(Debug, Clone, Copy)]
pub struct TxFees {
	/// Burned portion (`base_fee` * usage per dimension)
	pub fee_burn: u64,
	/// Miner portion (`priority_fee_rate` * bandwidth)
	pub fee_miner: u64,
	/// Total (burn + miner)
	pub fee_total: u64,
}

/// Computes next block's base fees from current block's usage
///
/// Each dimension adjusts independently. Max change is 12.5% per block.
/// Floor of 1 satoshi per unit. Uses u128 intermediates for overflow safety
pub fn next_base_fees(current: &BaseFees, usage: &BlockUsage, limits: &DimensionLimits) -> BaseFees {
	BaseFees {
		bandwidth: adjust_one(current.bandwidth, usage.bandwidth, limits.bandwidth_max),
		storage: adjust_one(current.storage, usage.storage, limits.storage_max),
		cpu: adjust_one(current.cpu, usage.cpu, limits.cpu_max),
	}
}

/// Adjusts a single dimension's base fee
///
/// Guarantees a minimum delta of 1 whenever usage differs from the
/// target, preventing base fees from getting stuck at low values due
/// to integer division flooring. Floor is `INITIAL_BASE_FEE` so fees
/// never drop below the activation value.
///
/// When usage is below target and the fee is already at the floor,
/// no adjustment is applied -- this prevents the fee from oscillating
/// between `INITIAL_BASE_FEE` and `INITIAL_BASE_FEE + 1` under
/// sustained low usage, which would make the fee market noisy without
/// conveying useful price information
#[allow(
	clippy::cast_possible_truncation, // u128 -> u64: delta bounded by base_fee (u64)
	clippy::arithmetic_side_effects, // u128 intermediates for overflow safety
	clippy::cast_lossless // u64 -> u128: explicit widening for clarity
)]
fn adjust_one(base_fee: u64, usage: u64, max: u64) -> u64 {
	let target = max / 2;
	if target == 0 {
		return base_fee.max(INITIAL_BASE_FEE);
	}
	let diff = usage.abs_diff(target);
	if diff == 0 {
		return base_fee;
	}
	// Already at floor and usage is below target -- no point adjusting
	// downward since the floor will clamp it right back
	if usage < target && base_fee <= INITIAL_BASE_FEE {
		return INITIAL_BASE_FEE;
	}
	let delta = (base_fee as u128 * diff as u128 / (target as u128 * 8)) as u64;
	// Guarantee minimum adjustment of 1 when usage differs from target
	let delta = delta.max(1);
	let new_fee = if usage > target {
		base_fee.saturating_add(delta)
	} else {
		base_fee.saturating_sub(delta)
	};
	new_fee.max(INITIAL_BASE_FEE)
}

/// Computes fee breakdown for a transaction
///
/// `bandwidth`: serialized tx size in bytes.
/// `storage`: max(0, outputs - inputs).
/// `cpu`: total CPU cost from script execution.
/// `priority_fee_rate`: from V2 tx field (or derived for V1)
pub const fn compute_tx_fees(
	bandwidth: u64,
	storage: u64,
	cpu: u64,
	priority_fee_rate: u32,
	base: &BaseFees,
) -> TxFees {
	let fee_burn = bandwidth
		.saturating_mul(base.bandwidth)
		.saturating_add(storage.saturating_mul(base.storage))
		.saturating_add(cpu.saturating_mul(base.cpu));
	let fee_miner = (priority_fee_rate as u64).saturating_mul(bandwidth);
	TxFees {
		fee_burn,
		fee_miner,
		fee_total: fee_burn.saturating_add(fee_miner),
	}
}

/// Size in bytes of a minimal P2PKH input spend (prevout + sequence + ECDSA sig + pubkey)
const SPEND_INPUT_SIZE: u64 = 148;

/// CPU cost to verify a minimal input (one ECDSA signature check)
const SPEND_INPUT_CPU: u64 = 50;

/// Computes the dynamic dust limit from current base fees
///
/// Returns the minimum output value (in satoshis) that would cover the
/// base fees to spend it as a P2PKH ECDSA input. Uses ECDSA (the most
/// expensive spend type) as the baseline so no output type produces
/// dust that is uneconomical to spend. Storage dimension is excluded
/// because spending an input reduces the UTXO set (net -1)
pub fn compute_dust_limit(base_fees: &BaseFees) -> i64 {
	let cost = base_fees
		.bandwidth
		.saturating_mul(SPEND_INPUT_SIZE)
		.saturating_add(base_fees.cpu.saturating_mul(SPEND_INPUT_CPU));
	// cost is bounded: u64 * 148 + u64 * 50, fits in u64.
	// Output values are i64, so clamp to i64::MAX (unreachable in practice).
	// The .min() guarantees cost <= i64::MAX so the cast never wraps
	#[allow(clippy::cast_possible_wrap)] // value is clamped to i64::MAX above
	{
		cost.min(i64::MAX as u64) as i64
	}
}

/// Checks whether a tx's fee caps accept the current base fees
///
/// Parameter order: bandwidth, storage, cpu (matching `BaseFees` field order).
/// `u32::MAX` means no cap (always passes)
pub fn validate_fee_caps(max_fee_bandwidth: u32, max_fee_storage: u32, max_fee_cpu: u32, base: &BaseFees) -> bool {
	(max_fee_bandwidth == u32::MAX || u64::from(max_fee_bandwidth) >= base.bandwidth)
		&& (max_fee_storage == u32::MAX || u64::from(max_fee_storage) >= base.storage)
		&& (max_fee_cpu == u32::MAX || u64::from(max_fee_cpu) >= base.cpu)
}
