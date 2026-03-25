// SPDX-License-Identifier: Apache-2.0

//! Wallet tab -- balance info, UTXO list, and transaction history

use ratatui::{
	Frame,
	layout::{Constraint, Direction, Layout, Rect},
	style::{Color, Modifier, Style},
	text::{Line, Span},
	widgets::{Block, Borders, Cell, Paragraph, Row, Table},
};

use i0coin_core::address::Address;
use i0coin_core::script::engine::OutputType;
use i0coin_core::types::hash::Hash256;
use i0coin_core::wallet::{WalletInfo, WalletTx, WalletUtxo};

/// Formats a base-unit amount as "X.YYYYYYYY I0C"
#[allow(clippy::arithmetic_side_effects)] // divisor is a non-zero constant
pub fn format_i0c(base_units: u64) -> String {
	let whole = base_units / 100_000_000;
	let frac = base_units % 100_000_000;
	format!("{whole}.{frac:08} I0C")
}

/// Resolves a UTXO's address hash and output type into a bech32m address string
///
/// Constructs a P2PKH address (even version) from the hash and output type.
/// Returns a placeholder on encoding failure (should never happen for valid `OutputType`)
#[allow(clippy::arithmetic_side_effects)] // OutputType only has values 0 and 1, *2 cannot overflow
pub fn resolve_utxo_address(address_hash: &[u8; 32], output_type: OutputType) -> String {
	let addr = Address::new(output_type.as_u8() * 2, *address_hash);
	addr.encode().unwrap_or_else(|_| "<invalid>".to_string())
}

/// Formats a net amount (positive = received, negative = sent)
#[allow(clippy::arithmetic_side_effects)] // unsigned_abs handles i64::MIN safely
pub fn format_net_amount(net: i64) -> (String, Color) {
	let abs_val = net.unsigned_abs();
	let whole = abs_val / 100_000_000;
	let frac = abs_val % 100_000_000;
	if net >= 0 {
		(format!("+{whole}.{frac:08} I0C"), Color::Green)
	} else {
		(format!("-{whole}.{frac:08} I0C"), Color::Red)
	}
}

/// Which subtab is active in the wallet tab
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WalletSubTab {
	/// Unspent transaction outputs
	Utxos,
	/// Transaction history
	Transactions,
}

/// Renders the wallet tab with info panel and active subtab
pub fn render(
	frame: &mut Frame,
	area: Rect,
	info: &WalletInfo,
	sub_tab: WalletSubTab,
	utxos: &[([u8; 36], WalletUtxo)],
	txs: &[(u32, WalletTx)],
	current_height: u32,
) {
	let layout = Layout::default()
		.direction(Direction::Vertical)
		.constraints([
			Constraint::Length(7), // info panel (extra line for warnings)
			Constraint::Min(4),    // subtab content
		])
		.split(area);

	#[allow(clippy::indexing_slicing)] // layout produces exactly 2 elements
	{
		render_info(frame, layout[0], info, utxos.len());
		match sub_tab {
			WalletSubTab::Utxos => render_utxos(frame, layout[1], utxos, current_height),
			WalletSubTab::Transactions => render_txs(frame, layout[1], txs, current_height),
		}
	}
}

/// Renders the wallet info summary panel
fn render_info(frame: &mut Frame, area: Rect, info: &WalletInfo, utxo_count: usize) {
	let balance_str = format_i0c(info.balance);
	let scanning_str = if info.scanning { "Yes" } else { "No" };
	let scanning_color = if info.scanning { Color::Yellow } else { Color::Green };

	let keys_str = if info.watch_only_keys > 0 {
		format!("{} ({} watch-only)", info.total_keys, info.watch_only_keys)
	} else {
		format!("{}", info.total_keys)
	};

	let mut text = vec![
		Line::from(vec![
			Span::styled("Balance: ", Style::default().fg(Color::Gray)),
			Span::styled(
				balance_str,
				Style::default().fg(Color::White).add_modifier(Modifier::BOLD),
			),
		]),
		Line::from(vec![
			Span::styled("Keys: ", Style::default().fg(Color::Gray)),
			Span::styled(keys_str, Style::default().fg(Color::White)),
		]),
		Line::from(vec![
			Span::styled("Transactions: ", Style::default().fg(Color::Gray)),
			Span::styled(format!("{}", info.tx_count), Style::default().fg(Color::White)),
		]),
		Line::from(vec![
			Span::styled("Scanning: ", Style::default().fg(Color::Gray)),
			Span::styled(scanning_str, Style::default().fg(scanning_color)),
		]),
	];

	// Warn if UTXOs exist but no transaction history has been recorded
	if utxo_count > 0 && info.tx_count == 0 {
		text.push(Line::from(vec![Span::styled(
			"TX history missing -- run rescanblockchain via RPC",
			Style::default().fg(Color::Yellow),
		)]));
	}

	let paragraph = Paragraph::new(text).block(
		Block::default()
			.borders(Borders::ALL)
			.title("Wallet Info")
			.border_style(Style::default().fg(Color::Cyan)),
	);
	frame.render_widget(paragraph, area);
}

/// Renders the UTXOs subtab as a table sorted by height descending
fn render_utxos(frame: &mut Frame, area: Rect, utxos: &[([u8; 36], WalletUtxo)], current_height: u32) {
	let header = Row::new(vec![
		Cell::from("Outpoint"),
		Cell::from("Address"),
		Cell::from("Amount"),
		Cell::from("Conf"),
		Cell::from("CB"),
	])
	.style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD));

	let mut sorted: Vec<&([u8; 36], WalletUtxo)> = utxos.iter().collect();
	sorted.sort_by(|a, b| b.1.height.cmp(&a.1.height));

	let rows: Vec<Row> = sorted
		.iter()
		.map(|(outpoint, utxo)| {
			let mut txid_bytes = [0u8; 32];
			txid_bytes.copy_from_slice(&outpoint[..32]);
			let txid = Hash256::from_bytes(txid_bytes);
			let txid_str = format!("{txid}");
			#[allow(clippy::indexing_slicing)] // hex hash Display is always 64 ASCII chars
			let txid_short = &txid_str[..12];
			let vout_bytes: [u8; 4] = [outpoint[32], outpoint[33], outpoint[34], outpoint[35]];
			let vout = u32::from_le_bytes(vout_bytes);
			let outpoint_str = format!("{txid_short}..:{vout}");

			let address = resolve_utxo_address(&utxo.address_hash, utxo.output_type);
			let addr_display = truncate_address(&address, 20);

			let value = u64::try_from(utxo.tx_out.value).unwrap_or(0);
			let amount_str = format_i0c(value);

			let confirmations = current_height.saturating_sub(utxo.height).saturating_add(1);
			let conf_str = format!("{confirmations}");

			let cb_str = if utxo.is_coinbase { "yes" } else { "" };

			Row::new(vec![
				Cell::from(outpoint_str),
				Cell::from(addr_display),
				Cell::from(amount_str),
				Cell::from(conf_str),
				Cell::from(cb_str),
			])
		})
		.collect();

	let title = format!("UTXOs ({}) [1]", utxos.len());
	let table = Table::new(
		rows,
		vec![
			Constraint::Length(20), // Outpoint
			Constraint::Length(22), // Address
			Constraint::Length(22), // Amount
			Constraint::Length(8),  // Conf
			Constraint::Length(4),  // CB
		],
	)
	.header(header)
	.block(
		Block::default()
			.borders(Borders::ALL)
			.title(title)
			.border_style(Style::default().fg(Color::Yellow)),
	);

	frame.render_widget(table, area);
}

/// Truncates an address string for display, keeping prefix and suffix
///
/// Bech32m addresses are always ASCII, so byte indexing is safe
#[allow(clippy::indexing_slicing)] // bech32m addresses are ASCII-only, lengths validated before slicing
fn truncate_address(addr: &str, max_len: usize) -> String {
	if addr.len() <= max_len {
		return addr.to_string();
	}
	let prefix_len = 10;
	let suffix_len = 6;
	let prefix = &addr[..prefix_len];
	let suffix = &addr[addr.len().saturating_sub(suffix_len)..];
	format!("{prefix}..{suffix}")
}

/// Renders the transactions subtab as a table (newest first)
fn render_txs(frame: &mut Frame, area: Rect, txs: &[(u32, WalletTx)], current_height: u32) {
	let header = Row::new(vec![
		Cell::from("TxID"),
		Cell::from("Net"),
		Cell::from("Height"),
		Cell::from("Conf"),
	])
	.style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD));

	let rows: Vec<Row> = txs
		.iter()
		.map(|(height, tx)| {
			let txid_str = format!("{}", tx.txid);
			let txid_display = if txid_str.len() > 12 {
				#[allow(clippy::indexing_slicing)] // hex hash always > 12 chars
				let s = &txid_str[..12];
				format!("{s}..")
			} else {
				txid_str
			};

			#[allow(clippy::arithmetic_side_effects)] // negation and sum of wallet entry values
			let net: i64 = tx
				.entries
				.iter()
				.map(|e| if e.is_input { -e.value } else { e.value })
				.sum();

			let (net_str, net_color) = format_net_amount(net);

			let confirmations = current_height.saturating_sub(*height).saturating_add(1);

			Row::new(vec![
				Cell::from(txid_display),
				Cell::from(net_str).style(Style::default().fg(net_color)),
				Cell::from(format!("{height}")),
				Cell::from(format!("{confirmations}")),
			])
		})
		.collect();

	let title = format!("Transactions ({}) [2]", txs.len());
	let table = Table::new(
		rows,
		vec![
			Constraint::Length(16), // TxID
			Constraint::Length(24), // Net
			Constraint::Length(10), // Height
			Constraint::Length(8),  // Conf
		],
	)
	.header(header)
	.block(
		Block::default()
			.borders(Borders::ALL)
			.title(title)
			.border_style(Style::default().fg(Color::Cyan)),
	);

	frame.render_widget(table, area);
}
