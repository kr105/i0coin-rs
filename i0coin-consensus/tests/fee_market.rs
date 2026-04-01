// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

use i0coin_consensus::consensus::fee::{
	BaseFees, BlockUsage, DimensionLimits, INITIAL_BASE_FEE, compute_tx_fees, next_base_fees, validate_fee_caps,
};

const fn test_limits() -> DimensionLimits {
	DimensionLimits {
		bandwidth_max: 8_000_000,
		storage_max: 1_000,
		cpu_max: 100_000,
	}
}

#[test]
fn base_fee_empty_block_decreases() {
	let fees = BaseFees {
		bandwidth: 100,
		storage: 100,
		cpu: 100,
	};
	let usage = BlockUsage::default();
	let next = next_base_fees(&fees, &usage, &test_limits());
	// delta = 100 * 500_000 / (500_000 * 8) = 12, clamped to max(1) = 12
	assert_eq!(next.bandwidth, 88);
	assert_eq!(next.storage, 88);
	assert_eq!(next.cpu, 88);
}

#[test]
fn base_fee_full_block_increases() {
	let fees = BaseFees {
		bandwidth: 100,
		storage: 100,
		cpu: 100,
	};
	let limits = test_limits();
	let usage = BlockUsage {
		bandwidth: limits.bandwidth_max,
		storage: limits.storage_max,
		cpu: limits.cpu_max,
	};
	let next = next_base_fees(&fees, &usage, &limits);
	assert_eq!(next.bandwidth, 112);
	assert_eq!(next.storage, 112);
	assert_eq!(next.cpu, 112);
}

#[test]
fn base_fee_at_target_unchanged() {
	let fees = BaseFees {
		bandwidth: 100,
		storage: 100,
		cpu: 100,
	};
	let limits = test_limits();
	let usage = BlockUsage {
		bandwidth: limits.bandwidth_max / 2,
		storage: limits.storage_max / 2,
		cpu: limits.cpu_max / 2,
	};
	let next = next_base_fees(&fees, &usage, &limits);
	assert_eq!(next, fees);
}

#[test]
fn base_fee_floor_at_initial() {
	// Floor is INITIAL_BASE_FEE (8), not 1
	let fees = BaseFees {
		bandwidth: INITIAL_BASE_FEE,
		storage: INITIAL_BASE_FEE,
		cpu: INITIAL_BASE_FEE,
	};
	let next = next_base_fees(&fees, &BlockUsage::default(), &test_limits());
	assert_eq!(next.bandwidth, INITIAL_BASE_FEE);
	assert_eq!(next.storage, INITIAL_BASE_FEE);
	assert_eq!(next.cpu, INITIAL_BASE_FEE);
}

#[test]
fn base_fee_low_fee_still_adjusts() {
	// With min delta guarantee, even low fees adjust by at least 1
	let fees = BaseFees {
		bandwidth: INITIAL_BASE_FEE,
		storage: INITIAL_BASE_FEE,
		cpu: INITIAL_BASE_FEE,
	};
	let limits = test_limits();
	let usage = BlockUsage {
		bandwidth: limits.bandwidth_max,
		storage: limits.storage_max,
		cpu: limits.cpu_max,
	};
	let next = next_base_fees(&fees, &usage, &limits);
	// delta = 8/8 = 1, min delta = 1, so fee goes from 8 to 9
	assert_eq!(next.bandwidth, 9);
	assert_eq!(next.storage, 9);
	assert_eq!(next.cpu, 9);
}

#[test]
fn base_fee_empty_block_low_fee_decreases_to_floor() {
	// Empty block: fee decreases by at least 1, but floor is INITIAL_BASE_FEE
	let fees = BaseFees {
		bandwidth: INITIAL_BASE_FEE,
		storage: INITIAL_BASE_FEE,
		cpu: INITIAL_BASE_FEE,
	};
	let next = next_base_fees(&fees, &BlockUsage::default(), &test_limits());
	// Would decrease by 1 but floor is INITIAL_BASE_FEE
	assert_eq!(next.bandwidth, INITIAL_BASE_FEE);
}

#[test]
fn initial_base_fee_is_8() {
	assert_eq!(INITIAL_BASE_FEE, 8);
	assert_eq!(
		BaseFees::initial(),
		BaseFees {
			bandwidth: 8,
			storage: 8,
			cpu: 8
		}
	);
}

#[test]
fn compute_fees_basic() {
	let base = BaseFees {
		bandwidth: 10,
		storage: 20,
		cpu: 5,
	};
	let fees = compute_tx_fees(200, 3, 100, 50, &base);
	assert_eq!(fees.fee_burn, 2560);
	assert_eq!(fees.fee_miner, 10000);
	assert_eq!(fees.fee_total, 12560);
}

#[test]
fn compute_fees_zero_storage() {
	let base = BaseFees {
		bandwidth: 10,
		storage: 20,
		cpu: 5,
	};
	let fees = compute_tx_fees(200, 0, 100, 50, &base);
	assert_eq!(fees.fee_burn, 2500);
}

#[test]
fn compute_fees_u32_max_priority_no_overflow() {
	let base = BaseFees {
		bandwidth: 1,
		storage: 1,
		cpu: 1,
	};
	let fees = compute_tx_fees(1_000_000, 0, 0, u32::MAX, &base);
	assert_eq!(fees.fee_miner, u64::from(u32::MAX) * 1_000_000);
}

#[test]
fn fee_caps_pass() {
	let base = BaseFees {
		bandwidth: 10,
		storage: 20,
		cpu: 5,
	};
	assert!(validate_fee_caps(10, 20, 5, &base));
	assert!(validate_fee_caps(u32::MAX, u32::MAX, u32::MAX, &base));
}

#[test]
fn fee_caps_fail_one_dimension() {
	let base = BaseFees {
		bandwidth: 10,
		storage: 20,
		cpu: 5,
	};
	assert!(!validate_fee_caps(9, 20, 5, &base)); // bandwidth too low
	assert!(!validate_fee_caps(10, 19, 5, &base)); // storage too low
	assert!(!validate_fee_caps(10, 20, 4, &base)); // cpu too low
}

#[test]
fn storage_cost_consolidation_is_zero() {
	let base = BaseFees {
		bandwidth: 1,
		storage: 100,
		cpu: 1,
	};
	let fees = compute_tx_fees(100, 0, 10, 1, &base);
	assert_eq!(fees.fee_burn, 100 + 10);
}

#[test]
fn storage_cost_creation() {
	let base = BaseFees {
		bandwidth: 1,
		storage: 100,
		cpu: 1,
	};
	let fees = compute_tx_fees(100, 2, 10, 1, &base);
	assert_eq!(fees.fee_burn, 100 + 200 + 10);
}
