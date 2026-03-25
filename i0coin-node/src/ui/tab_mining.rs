// SPDX-License-Identifier: Apache-2.0

//! Mining tab -- miner status, current block, last mined block

use ratatui::{
	Frame,
	layout::{Constraint, Direction, Layout, Rect},
	style::{Color, Modifier, Style},
	text::{Line, Span},
	widgets::{Block, Borders, Paragraph},
};
use std::sync::atomic::Ordering;

use i0coin_core::miner::{MinerHandle, format_hashrate, format_u64, now_epoch_ms};

/// Renders the mining tab with status, current block, and last mined panels
pub fn render(frame: &mut Frame, area: Rect, miner: &MinerHandle) {
	let main_layout = Layout::default()
		.direction(Direction::Vertical)
		.constraints([
			Constraint::Length(9), // top row
			Constraint::Length(8), // bottom row (up to 4 mined blocks + borders)
			Constraint::Min(0),    // absorb remaining space
		])
		.split(area);

	// Top row: Miner Status | Current Block
	#[allow(clippy::indexing_slicing)] // layout produces exactly 3 elements
	let top_row = Layout::default()
		.direction(Direction::Horizontal)
		.constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
		.split(main_layout[0]);

	#[allow(clippy::indexing_slicing)] // layout produces exactly 2 (top) and 3 (main) elements
	{
		render_status(frame, top_row[0], miner);
		render_current_block(frame, top_row[1], miner);
		render_last_mined(frame, main_layout[1], miner);
	}
}

/// Returns the status label and color for the miner's current state
fn mining_status(miner: &MinerHandle) -> (&'static str, Color) {
	let stats = miner.stats();
	if stats.is_grinding.load(Ordering::Relaxed) {
		("Mining", Color::Green)
	} else if miner.is_running() {
		("Waiting", Color::Yellow)
	} else {
		("Stopped", Color::Red)
	}
}

/// Computes the current hashrate from miner stats
///
/// Returns 0.0 if not actively grinding or if no time has elapsed
#[allow(clippy::cast_precision_loss, clippy::float_arithmetic)] // display-only hashrate calculation
fn current_hashrate(miner: &MinerHandle) -> f64 {
	let stats = miner.stats();
	if !stats.is_grinding.load(Ordering::Relaxed) {
		return 0.0;
	}
	let start_ms = stats.grind_start_ms.load(Ordering::Relaxed);
	if start_ms == 0 {
		return 0.0;
	}
	let now = now_epoch_ms();
	let elapsed_ms = now.saturating_sub(start_ms);
	if elapsed_ms == 0 {
		return 0.0;
	}
	let hashes = stats.current_hashes.load(Ordering::Relaxed);
	hashes as f64 / (elapsed_ms as f64 / 1000.0)
}

/// Renders the Miner Status panel (left top)
fn render_status(frame: &mut Frame, area: Rect, miner: &MinerHandle) {
	let stats = miner.stats();
	let (status_label, status_color) = mining_status(miner);
	let hashrate = current_hashrate(miner);
	let threads = stats.thread_count.load(Ordering::Relaxed);
	let blocks_mined = stats.blocks_mined.load(Ordering::Relaxed);

	let text = vec![
		Line::from(vec![
			Span::styled("Status: ", Style::default().fg(Color::Gray)),
			Span::styled(
				status_label,
				Style::default().fg(status_color).add_modifier(Modifier::BOLD),
			),
		]),
		Line::from(vec![
			Span::styled("Hashrate: ", Style::default().fg(Color::Gray)),
			Span::styled(format_hashrate(hashrate), Style::default().fg(Color::White)),
		]),
		Line::from(vec![
			Span::styled("Threads: ", Style::default().fg(Color::Gray)),
			Span::styled(threads.to_string(), Style::default().fg(Color::White)),
		]),
		Line::from(vec![
			Span::styled("Blocks Mined: ", Style::default().fg(Color::Gray)),
			Span::styled(blocks_mined.to_string(), Style::default().fg(Color::White)),
		]),
		Line::from(vec![Span::styled(
			"[m] Toggle Mining",
			Style::default().fg(Color::DarkGray),
		)]),
	];

	let paragraph = Paragraph::new(text).block(
		Block::default()
			.borders(Borders::ALL)
			.title("Miner Status")
			.border_style(Style::default().fg(Color::Cyan)),
	);
	frame.render_widget(paragraph, area);
}

/// Renders the Current Block panel (right top)
fn render_current_block(frame: &mut Frame, area: Rect, miner: &MinerHandle) {
	let stats = miner.stats();
	let is_grinding = stats.is_grinding.load(Ordering::Relaxed);

	let text = if is_grinding {
		let height = stats.mining_height.load(Ordering::Relaxed);
		let bits = stats.difficulty_bits.load(Ordering::Relaxed);
		let hashes = stats.current_hashes.load(Ordering::Relaxed);
		let start_ms = stats.grind_start_ms.load(Ordering::Relaxed);

		// Copy prev hash string out of the mutex so the guard is dropped immediately
		let mut prev_hash_short = stats
			.current_prev_hash
			.lock()
			.unwrap_or_else(std::sync::PoisonError::into_inner)
			.to_string();
		// Truncate to first 16 hex chars
		if prev_hash_short.len() > 16 {
			prev_hash_short.truncate(16);
			prev_hash_short.push_str("...");
		}

		let elapsed_str = {
			let now = now_epoch_ms();
			#[allow(clippy::cast_precision_loss, clippy::float_arithmetic)] // display-only elapsed
			let elapsed_secs = now.saturating_sub(start_ms) as f64 / 1000.0;
			format!("{elapsed_secs:.1}s")
		};

		vec![
			Line::from(vec![
				Span::styled("Height: ", Style::default().fg(Color::Gray)),
				Span::styled(format_u64(u64::from(height)), Style::default().fg(Color::White)),
			]),
			Line::from(vec![
				Span::styled("Prev Hash: ", Style::default().fg(Color::Gray)),
				Span::styled(prev_hash_short, Style::default().fg(Color::White)),
			]),
			Line::from(vec![
				Span::styled("Difficulty: ", Style::default().fg(Color::Gray)),
				Span::styled(format!("{bits:#010x}"), Style::default().fg(Color::White)),
			]),
			Line::from(vec![
				Span::styled("Hashes: ", Style::default().fg(Color::Gray)),
				Span::styled(format_u64(hashes), Style::default().fg(Color::White)),
			]),
			Line::from(vec![
				Span::styled("Elapsed: ", Style::default().fg(Color::Gray)),
				Span::styled(elapsed_str, Style::default().fg(Color::White)),
			]),
		]
	} else {
		vec![
			Line::from(vec![
				Span::styled("Height: ", Style::default().fg(Color::Gray)),
				Span::styled("-", Style::default().fg(Color::DarkGray)),
			]),
			Line::from(vec![
				Span::styled("Prev Hash: ", Style::default().fg(Color::Gray)),
				Span::styled("-", Style::default().fg(Color::DarkGray)),
			]),
			Line::from(vec![
				Span::styled("Difficulty: ", Style::default().fg(Color::Gray)),
				Span::styled("-", Style::default().fg(Color::DarkGray)),
			]),
			Line::from(vec![
				Span::styled("Hashes: ", Style::default().fg(Color::Gray)),
				Span::styled("-", Style::default().fg(Color::DarkGray)),
			]),
			Line::from(vec![
				Span::styled("Elapsed: ", Style::default().fg(Color::Gray)),
				Span::styled("-", Style::default().fg(Color::DarkGray)),
			]),
		]
	};

	let paragraph = Paragraph::new(text).block(
		Block::default()
			.borders(Borders::ALL)
			.title("Current Block")
			.border_style(Style::default().fg(Color::Cyan)),
	);
	frame.render_widget(paragraph, area);
}

/// Renders the Last Mined Blocks panel (bottom)
fn render_last_mined(frame: &mut Frame, area: Rect, miner: &MinerHandle) {
	let stats = miner.stats();

	// Copy data out of the mutex immediately so the guard is dropped
	let entries: Vec<(u32, String, u32, f64)> = {
		let history = stats
			.last_mined
			.lock()
			.unwrap_or_else(std::sync::PoisonError::into_inner);
		history
			.iter()
			.map(|m| {
				let mut hash_short = m.hash.to_string();
				if hash_short.len() > 16 {
					hash_short.truncate(16);
					hash_short.push_str("..");
				}
				(m.height, hash_short, m.nonce, m.elapsed_secs)
			})
			.collect()
	};

	let text = if entries.is_empty() {
		vec![Line::from(vec![Span::styled(
			"None",
			Style::default().fg(Color::DarkGray),
		)])]
	} else {
		entries
			.iter()
			.map(|(height, hash, nonce, elapsed_secs)| {
				Line::from(vec![
					Span::styled("Height: ", Style::default().fg(Color::Gray)),
					Span::styled(format_u64(u64::from(*height)), Style::default().fg(Color::White)),
					Span::styled("  Hash: ", Style::default().fg(Color::Gray)),
					Span::styled(hash.clone(), Style::default().fg(Color::White)),
					Span::styled("  Nonce: ", Style::default().fg(Color::Gray)),
					Span::styled(format_u64(u64::from(*nonce)), Style::default().fg(Color::White)),
					Span::styled("  Time: ", Style::default().fg(Color::Gray)),
					Span::styled(format!("{elapsed_secs:.1}s"), Style::default().fg(Color::White)),
				])
			})
			.collect()
	};

	let paragraph = Paragraph::new(text).block(
		Block::default()
			.borders(Borders::ALL)
			.title("Last Mined Blocks")
			.border_style(Style::default().fg(Color::Cyan)),
	);
	frame.render_widget(paragraph, area);
}
