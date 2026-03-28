// SPDX-License-Identifier: Apache-2.0

use anyhow::{Context, Result};
use ratatui::{
	DefaultTerminal, Frame,
	crossterm::event::{self, Event, KeyCode},
	layout::{Constraint, Direction, Layout, Rect},
	style::{Color, Modifier, Style},
	text::{Line, Span},
	widgets::Paragraph,
};
use std::{collections::VecDeque, sync::Arc, time::Duration};
use tokio::sync::mpsc;

use i0coin_core::{
	mempool::{MempoolStats, RecentTxEntry},
	miner::MinerHandle,
	nodes::NodeManager,
	wallet::{Wallet, WalletInfo},
};

use super::{tab_logs, tab_mempool, tab_mining, tab_overview, tab_peers, tab_wallet};
use i0coin_core::tui_layer::TuiLogEntry;

/// Number of tabs in the TUI
const TAB_COUNT: usize = 6;

/// Tab label names in display order
const TAB_NAMES: [&str; TAB_COUNT] = ["Overview", "Mempool", "Peers", "Logs", "Mining", "Wallet"];

/// Interval between stats-driven redraws when no log events arrive
const STATS_REFRESH_INTERVAL: Duration = Duration::from_secs(2);

/// Spinner frames for loading animation
const SPINNER: &[char] = &['|', '/', '-', '\\'];

/// Mutable state tracked across TUI redraws for rate calculations
struct TuiState {
	/// Chain height at the previous redraw
	prev_height: u32,
	/// Timestamp of the previous redraw
	prev_time: std::time::Instant,
	/// Computed headers-per-second rate
	headers_per_sec: f64,
	/// Currently active tab index (0-4)
	active_tab: usize,
	/// Mempool statistics (updated when wired in)
	mempool_stats: MempoolStats,
	/// Recent mempool transactions (updated when wired in)
	mempool_recent: Vec<RecentTxEntry>,
	/// Active subtab in the wallet tab
	wallet_sub_tab: tab_wallet::WalletSubTab,
	/// Spinner frame counter
	spinner_tick: usize,
}

/// Initializes and runs the TUI application
///
/// Takes ownership of all arguments because this runs via `spawn_blocking`
/// which requires `'static + Send`
// spawn_blocking requires 'static + Send, so ownership is needed
#[allow(clippy::needless_pass_by_value)]
pub fn tui_start(
	node_manager: Arc<NodeManager>,
	log_receiver: mpsc::Receiver<TuiLogEntry>,
	mempool: Arc<tokio::sync::RwLock<i0coin_core::mempool::Mempool>>,
	miner: MinerHandle,
	wallet: Arc<Wallet>,
) {
	let terminal = ratatui::init();
	if let Err(e) = run(terminal, &node_manager, log_receiver, &mempool, &miner, &wallet) {
		// TUI owns the terminal and the tracing channel may be dead, stderr is the only output option
		#[allow(clippy::print_stderr)]
		{
			eprintln!("TUI error: {e:?}");
		}
	}
	ratatui::restore();
}

/// Main TUI application loop
///
/// Only redraws when new log messages arrive, a key is pressed,
/// or the stats refresh interval elapses
fn run(
	mut terminal: DefaultTerminal,
	node_manager: &Arc<NodeManager>,
	mut log_receiver: mpsc::Receiver<TuiLogEntry>,
	mempool: &Arc<tokio::sync::RwLock<i0coin_core::mempool::Mempool>>,
	miner: &MinerHandle,
	wallet: &Wallet,
) -> Result<()> {
	let mut log_buffer = VecDeque::new();
	let mut last_draw = std::time::Instant::now();
	let mut tui_state = TuiState {
		prev_height: node_manager.chain_height(),
		prev_time: std::time::Instant::now(),
		headers_per_sec: 0.0,
		active_tab: 0,
		mempool_stats: MempoolStats::default(),
		mempool_recent: Vec::new(),
		wallet_sub_tab: tab_wallet::WalletSubTab::Utxos,
		spinner_tick: 0,
	};

	// Initial draw so the screen isn't blank
	terminal.draw(|f| draw(f, node_manager, &log_buffer, &mut tui_state, miner, wallet))?;

	loop {
		let mut needs_redraw = false;

		// Drain all pending log messages
		while let Ok(log_message) = log_receiver.try_recv() {
			log_buffer.push_back(log_message);
			if log_buffer.len() > 100 {
				log_buffer.pop_front();
			}
			needs_redraw = true;
		}

		// Periodic redraw: faster during loading for spinner animation
		let loading = !node_manager.loading_status().is_empty();
		let refresh = if loading {
			Duration::from_millis(200)
		} else {
			STATS_REFRESH_INTERVAL
		};
		if last_draw.elapsed() >= refresh {
			needs_redraw = true;
		}

		if needs_redraw {
			// Update mempool stats from the shared mempool
			if let Ok(pool) = mempool.try_read() {
				tui_state.mempool_stats = pool.get_stats();
				tui_state.mempool_recent = pool.recent_entries(50);
			}

			// Update headers/s rate
			let current_height = node_manager.chain_height();
			let elapsed = tui_state.prev_time.elapsed().as_secs_f64();
			if elapsed > 0.5 {
				#[allow(clippy::cast_precision_loss)] // height delta fits comfortably in f64
				let delta = f64::from(current_height.saturating_sub(tui_state.prev_height));
				#[allow(clippy::float_arithmetic)] // rate calculation requires division
				{
					tui_state.headers_per_sec = delta / elapsed;
				}
				tui_state.prev_height = current_height;
				tui_state.prev_time = std::time::Instant::now();
			}

			terminal.draw(|f| draw(f, node_manager, &log_buffer, &mut tui_state, miner, wallet))?;
			last_draw = std::time::Instant::now();
		}

		// Block on keyboard events; use shorter timeout if we expect more logs soon
		let time_to_refresh = STATS_REFRESH_INTERVAL.saturating_sub(last_draw.elapsed());
		let poll_timeout = time_to_refresh.min(Duration::from_millis(500));

		if event::poll(poll_timeout).context("event poll failed")?
			&& let Event::Key(key) = event::read().context("event read failed")?
		{
			match key.code {
				KeyCode::Char('q') => break,
				KeyCode::Tab => {
					let loading = !node_manager.loading_status().is_empty();
					if loading {
						// During loading, toggle between Overview (0) and Logs (3)
						tui_state.active_tab = if tui_state.active_tab == 0 { 3 } else { 0 };
					} else {
						#[allow(clippy::arithmetic_side_effects)] // tab index wraps within small constant range
						{
							tui_state.active_tab = (tui_state.active_tab + 1) % TAB_COUNT;
						}
					}
					terminal.draw(|f| draw(f, node_manager, &log_buffer, &mut tui_state, miner, wallet))?;
					last_draw = std::time::Instant::now();
				}
				KeyCode::Char('m') if tui_state.active_tab == 4 => {
					miner.toggle();
					terminal.draw(|f| draw(f, node_manager, &log_buffer, &mut tui_state, miner, wallet))?;
					last_draw = std::time::Instant::now();
				}
				KeyCode::Char('1') if tui_state.active_tab == 5 => {
					tui_state.wallet_sub_tab = tab_wallet::WalletSubTab::Utxos;
					terminal.draw(|f| draw(f, node_manager, &log_buffer, &mut tui_state, miner, wallet))?;
					last_draw = std::time::Instant::now();
				}
				KeyCode::Char('2') if tui_state.active_tab == 5 => {
					tui_state.wallet_sub_tab = tab_wallet::WalletSubTab::Transactions;
					terminal.draw(|f| draw(f, node_manager, &log_buffer, &mut tui_state, miner, wallet))?;
					last_draw = std::time::Instant::now();
				}
				_ => {}
			}
		}
	}
	Ok(())
}

/// Renders the tab bar, active tab content, and help bar
#[allow(clippy::too_many_lines)] // tab dispatch with loading state, splitting would hurt readability
fn draw(
	frame: &mut Frame,
	node_manager: &NodeManager,
	log_buffer: &VecDeque<TuiLogEntry>,
	tui_state: &mut TuiState,
	miner: &MinerHandle,
	wallet: &Wallet,
) {
	let loading = node_manager.loading_status();
	let is_loading = !loading.is_empty();

	let main_chunks = Layout::default()
		.direction(Direction::Vertical)
		.constraints([
			Constraint::Length(1), // Tab bar
			Constraint::Min(4),    // Tab content
			Constraint::Length(1), // Help bar
		])
		.split(frame.area());

	// During loading, only Overview and Logs tabs are available
	#[allow(clippy::indexing_slicing)] // layout produces exactly 3 elements
	if is_loading {
		draw_loading_tab_bar(frame, main_chunks[0], tui_state.active_tab);
	} else {
		draw_tab_bar(frame, main_chunks[0], tui_state.active_tab);
	}

	let (stats, mut nodes) = node_manager.get_snapshot();
	let chain_height = node_manager.chain_height();
	let tip_bits = node_manager.chain_tip_bits();
	let block_height = node_manager.block_height();

	// Tab content
	#[allow(clippy::indexing_slicing)] // layout produces exactly 3 elements
	match tui_state.active_tab {
		0 => {
			if is_loading {
				tui_state.spinner_tick = tui_state.spinner_tick.wrapping_add(1);
				#[allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]
				// SPINNER is non-empty, modulo prevents OOB
				let spinner = SPINNER[tui_state.spinner_tick % SPINNER.len()];
				let area = main_chunks[1];
				let text = format!("{spinner} {loading}");
				// Center vertically and horizontally
				let v_pad = area.height.saturating_sub(1) / 2;
				let centered = Layout::default()
					.direction(Direction::Vertical)
					.constraints([Constraint::Length(v_pad), Constraint::Length(1), Constraint::Min(0)])
					.split(area);
				#[allow(clippy::indexing_slicing)] // layout produces exactly 3 elements
				let row = centered[1];
				#[allow(clippy::cast_possible_truncation)] // text length fits u16
				let h_pad = row.width.saturating_sub(text.len() as u16) / 2;
				let line = Line::from(vec![
					Span::raw(" ".repeat(h_pad as usize)),
					Span::styled(format!("{spinner} "), Style::default().fg(Color::Cyan)),
					Span::styled(loading, Style::default().fg(Color::White)),
				]);
				frame.render_widget(Paragraph::new(line), row);
			} else {
				let last_block_secs = node_manager.last_block_elapsed().map(|d| d.as_secs());
				let last_block_tx_count = node_manager.last_block_tx_count();
				let difficulty_algo = if block_height >= node_manager.fork_height {
					"ASERT"
				} else {
					i0coin_core::consensus::v1::difficulty::active_algorithm(block_height)
				};
				let data = tab_overview::OverviewData {
					stats: &stats,
					listen_port: node_manager.listen_port,
					port_reachable: node_manager.is_port_reachable(),
					chain_height,
					tip_bits,
					block_height,
					mempool_stats: &tui_state.mempool_stats,
					last_block_secs,
					last_block_tx_count: if last_block_tx_count > 0 {
						Some(last_block_tx_count as usize)
					} else {
						None
					},
					difficulty_algo,
					rss_mb: get_rss_mb(),
				};
				tab_overview::render(frame, main_chunks[1], &data);
			}
		}
		1 => {
			tab_mempool::render(
				frame,
				main_chunks[1],
				&tui_state.mempool_stats,
				&tui_state.mempool_recent,
			);
		}
		2 => {
			nodes.sort_by(|a, b| b.height.cmp(&a.height));
			tab_peers::render(frame, main_chunks[1], &nodes);
		}
		3 => {
			tab_logs::render(frame, main_chunks[1], log_buffer);
		}
		4 => tab_mining::render(frame, main_chunks[1], miner),
		5 => {
			let current_height = node_manager.block_height();
			let info = wallet.get_info(current_height).unwrap_or(WalletInfo {
				balance: 0,
				unconfirmed_balance: 0,
				immature_balance: 0,
				total_keys: 0,
				watch_only_keys: 0,
				tx_count: 0,
				scanning: false,
			});
			let utxos = wallet.tracker_store.list_unspent().unwrap_or_default();
			let txs = wallet.tracker_store.list_txs_reverse(0, 50).unwrap_or_default();
			tab_wallet::render(
				frame,
				main_chunks[1],
				&info,
				tui_state.wallet_sub_tab,
				&utxos,
				&txs,
				current_height,
			);
		}
		// active_tab is always 0..TAB_COUNT due to modulo in Tab handler
		_ => {}
	}

	// Help bar
	#[allow(clippy::indexing_slicing)] // layout produces exactly 3 elements
	draw_help_bar(frame, main_chunks[2], tui_state.active_tab);
}

/// Renders the tab bar with the active tab highlighted
fn draw_tab_bar(frame: &mut Frame, area: Rect, active_tab: usize) {
	let mut spans = Vec::new();
	spans.push(Span::raw(" "));

	for (i, name) in TAB_NAMES.iter().enumerate() {
		if i == active_tab {
			spans.push(Span::styled(
				format!("[{name}]"),
				Style::default().fg(Color::White).add_modifier(Modifier::BOLD),
			));
		} else {
			spans.push(Span::styled(format!("[{name}]"), Style::default().fg(Color::DarkGray)));
		}
		spans.push(Span::raw(" "));
	}

	frame.render_widget(Paragraph::new(Line::from(spans)), area);
}

/// Renders a reduced tab bar during startup loading (Overview + Logs only)
fn draw_loading_tab_bar(frame: &mut Frame, area: Rect, active_tab: usize) {
	let tabs = [("Overview", 0), ("Logs", 3)];
	let mut spans = Vec::new();
	spans.push(Span::raw(" "));
	for (name, idx) in &tabs {
		if active_tab == *idx {
			spans.push(Span::styled(
				format!("[{name}]"),
				Style::default().fg(Color::White).add_modifier(Modifier::BOLD),
			));
		} else {
			spans.push(Span::styled(format!("[{name}]"), Style::default().fg(Color::DarkGray)));
		}
		spans.push(Span::raw(" "));
	}
	frame.render_widget(Paragraph::new(Line::from(spans)), area);
}

/// Formats a number with comma separators (e.g. 1,234,567)
pub fn format_number(n: u32) -> String {
	let s = n.to_string();
	let mut result = String::with_capacity(s.len().saturating_add(s.len() / 3));
	for (i, c) in s.chars().rev().enumerate() {
		if i > 0 && i % 3 == 0 {
			result.push(',');
		}
		result.push(c);
	}
	result.chars().rev().collect()
}

/// Returns the current process RSS (resident set size) in megabytes
fn get_rss_mb() -> u64 {
	memory_stats::memory_stats().map_or(0, |s| s.physical_mem as u64 / (1024 * 1024))
}

/// Builds an ASCII progress bar like "████████░░░░"
pub fn format_progress_bar(ratio: f64, width: usize) -> String {
	#[allow(
		clippy::cast_sign_loss,
		clippy::cast_possible_truncation,
		clippy::cast_precision_loss,
		clippy::float_arithmetic
	)] // ratio is 0.0..=1.0, width is small, multiplication needed for bar sizing
	let filled = (ratio * width as f64) as usize;
	let empty = width.saturating_sub(filled);
	let mut bar = String::with_capacity(width);
	for _ in 0..filled {
		bar.push('\u{2588}'); // full block
	}
	for _ in 0..empty {
		bar.push('\u{2591}'); // light shade
	}
	bar
}

/// Renders the help bar at the bottom
fn draw_help_bar(frame: &mut Frame, area: Rect, active_tab: usize) {
	let mut spans = vec![
		Span::styled(" Tab", Style::default().fg(Color::White).add_modifier(Modifier::BOLD)),
		Span::styled(":switch", Style::default().fg(Color::DarkGray)),
		Span::styled("  ", Style::default()),
		Span::styled("q", Style::default().fg(Color::White).add_modifier(Modifier::BOLD)),
		Span::styled(":quit", Style::default().fg(Color::DarkGray)),
	];
	if active_tab == 4 {
		spans.push(Span::styled("  ", Style::default()));
		spans.push(Span::styled(
			"m",
			Style::default().fg(Color::White).add_modifier(Modifier::BOLD),
		));
		spans.push(Span::styled(":toggle mining", Style::default().fg(Color::DarkGray)));
	}
	if active_tab == 5 {
		spans.push(Span::styled("  ", Style::default()));
		spans.push(Span::styled(
			"1",
			Style::default().fg(Color::White).add_modifier(Modifier::BOLD),
		));
		spans.push(Span::styled(":utxos", Style::default().fg(Color::DarkGray)));
		spans.push(Span::styled("  ", Style::default()));
		spans.push(Span::styled(
			"2",
			Style::default().fg(Color::White).add_modifier(Modifier::BOLD),
		));
		spans.push(Span::styled(":transactions", Style::default().fg(Color::DarkGray)));
	}
	let help = Line::from(spans);
	frame.render_widget(Paragraph::new(help), area);
}
