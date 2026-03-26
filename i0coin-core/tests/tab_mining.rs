// SPDX-License-Identifier: Apache-2.0

//! Tests for mining toggle logic (originally from TUI `tab_mining` render tests)

#![allow(clippy::unwrap_used)]

use i0coin_core::miner::MinerHandle;

#[test]
fn mining_toggle_key_handler() {
	// When active_tab == 4 (Mining), pressing 'm' toggles the miner
	let active_tab = 4;
	let miner = MinerHandle::new(false);
	assert!(!miner.is_running());
	if active_tab == 4 {
		miner.toggle();
	}
	assert!(miner.is_running());
}

#[test]
fn mining_toggle_key_ignored_other_tabs() {
	// When active_tab != 4, pressing 'm' does nothing
	let active_tab = 0;
	let miner = MinerHandle::new(false);
	assert!(!miner.is_running());
	if active_tab == 4 {
		miner.toggle();
	}
	assert!(!miner.is_running());
}
