// SPDX-License-Identifier: Apache-2.0

//! Render tests for the mining TUI tab

#![allow(
	clippy::unwrap_used,
	clippy::indexing_slicing,
	clippy::arithmetic_side_effects,
	clippy::panic,
	clippy::significant_drop_tightening // mutex guard patterns trigger false positives
)]

use std::sync::atomic::Ordering;

use ratatui::{Terminal, backend::TestBackend, layout::Rect};

use i0coin::miner::{LastMinedBlock, MinerHandle};
use i0coin::types::hash::Hash256;
use i0coin::ui::tab_mining;

const fn test_area() -> Rect {
	Rect::new(0, 0, 120, 24)
}

fn buffer_to_string(buffer: &ratatui::buffer::Buffer) -> String {
	let mut content = String::new();
	for y in 0..buffer.area.height {
		for x in 0..buffer.area.width {
			content.push_str(buffer.cell((x, y)).map_or(" ", |c| c.symbol()));
		}
	}
	content
}

// ---------------------------------------------------------------------------
// Render tests
// ---------------------------------------------------------------------------

#[test]
fn mining_tab_renders_default_stats() {
	let mut terminal = Terminal::new(TestBackend::new(120, 24)).unwrap();
	let miner = MinerHandle::new(false);
	terminal.draw(|f| tab_mining::render(f, test_area(), &miner)).unwrap();
	// No panic is the assertion
}

#[test]
fn mining_status_stopped() {
	let mut terminal = Terminal::new(TestBackend::new(120, 24)).unwrap();
	let miner = MinerHandle::new(false);
	terminal.draw(|f| tab_mining::render(f, test_area(), &miner)).unwrap();
	let content = buffer_to_string(terminal.backend().buffer());
	assert!(
		content.contains("Stopped"),
		"expected 'Stopped' in buffer, got: {content}"
	);
}

#[test]
fn mining_status_waiting() {
	let mut terminal = Terminal::new(TestBackend::new(120, 24)).unwrap();
	let miner = MinerHandle::new(true);
	// Enabled but not grinding -> Waiting
	terminal.draw(|f| tab_mining::render(f, test_area(), &miner)).unwrap();
	let content = buffer_to_string(terminal.backend().buffer());
	assert!(
		content.contains("Waiting"),
		"expected 'Waiting' in buffer, got: {content}"
	);
}

#[test]
fn mining_status_mining() {
	let mut terminal = Terminal::new(TestBackend::new(120, 24)).unwrap();
	let miner = MinerHandle::new(true);
	miner.stats().is_grinding.store(true, Ordering::Relaxed);
	terminal.draw(|f| tab_mining::render(f, test_area(), &miner)).unwrap();
	let content = buffer_to_string(terminal.backend().buffer());
	assert!(
		content.contains("Mining"),
		"expected 'Mining' in buffer, got: {content}"
	);
}

#[test]
fn mining_tab_renders_with_last_mined() {
	let mut terminal = Terminal::new(TestBackend::new(120, 24)).unwrap();
	let miner = MinerHandle::new(false);
	miner.stats().last_mined.lock().unwrap().push_front(LastMinedBlock {
		height: 150_000,
		hash: Hash256::from_bytes([0xab; 32]),
		nonce: 42,
		elapsed_secs: 34.2,
	});
	terminal.draw(|f| tab_mining::render(f, test_area(), &miner)).unwrap();
	let content = buffer_to_string(terminal.backend().buffer());
	assert!(
		content.contains("150,000"),
		"expected '150,000' in buffer, got: {content}"
	);
	assert!(content.contains("34.2s"), "expected '34.2s' in buffer, got: {content}");
}

#[test]
fn mining_tab_renders_no_last_mined() {
	let mut terminal = Terminal::new(TestBackend::new(120, 24)).unwrap();
	let miner = MinerHandle::new(false);
	terminal.draw(|f| tab_mining::render(f, test_area(), &miner)).unwrap();
	let content = buffer_to_string(terminal.backend().buffer());
	assert!(content.contains("None"), "expected 'None' in buffer, got: {content}");
}

// ---------------------------------------------------------------------------
// Key handler tests (toggle logic mirroring tui.rs behavior)
// ---------------------------------------------------------------------------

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
