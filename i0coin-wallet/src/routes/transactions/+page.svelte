<script lang="ts">
  import { page } from '$app/stores';
  import { transactionsStore } from '$lib/stores/transactions';
  import { formatAmount, formatDate, formatConfirmations, shortenAddress } from '$lib/utils/format';
  import { ArrowUpRight, ArrowDownLeft, Pickaxe } from 'lucide-svelte';

  let typeFilter = $state<'all' | 'sent' | 'received' | 'mined'>('all');
  let search = $state($page.url.searchParams.get('search') ?? '');
  let expandedTxid = $state<string | null>(null);
  let sortKey = $state<'date' | 'amount' | 'confirmations'>('date');
  let sortAsc = $state(false);

  const filtered = $derived.by(() => {
    let txs = $transactionsStore;
    if (typeFilter !== 'all') {
      txs = txs.filter((tx) => tx.tx_type === typeFilter);
    }
    if (search) {
      const q = search.toLowerCase();
      txs = txs.filter((tx) =>
        tx.txid.toLowerCase().includes(q) ||
        tx.address.toLowerCase().includes(q) ||
        tx.label.toLowerCase().includes(q)
      );
    }
    txs = [...txs].sort((a, b) => {
      let cmp = 0;
      if (sortKey === 'date') cmp = a.date - b.date;
      else if (sortKey === 'amount') cmp = Math.abs(a.amount) - Math.abs(b.amount);
      else cmp = a.confirmations - b.confirmations;
      return sortAsc ? cmp : -cmp;
    });
    return txs;
  });

  function toggleSort(key: typeof sortKey) {
    if (sortKey === key) sortAsc = !sortAsc;
    else { sortKey = key; sortAsc = false; }
  }

  function toggleExpand(txid: string) {
    expandedTxid = expandedTxid === txid ? null : txid;
  }
</script>

<div class="tx-view">
  <h1 class="page-title">Transactions</h1>

  <div class="filters">
    <div class="filter-group">
      {#each ['all', 'sent', 'received', 'mined'] as t}
        <button class="filter-btn" class:active={typeFilter === t}
          onclick={() => typeFilter = t as typeof typeFilter}>{t}</button>
      {/each}
    </div>
    <input type="text" class="search-input" placeholder="Search by address, txid, or label..."
      bind:value={search} />
  </div>

  <div class="tx-table-wrapper">
    <table class="tx-table">
      <thead>
        <tr>
          <th class="sortable" onclick={() => toggleSort('date')}>
            Date {sortKey === 'date' ? (sortAsc ? '↑' : '↓') : ''}
          </th>
          <th>Type</th>
          <th>Address / Label</th>
          <th class="sortable right" onclick={() => toggleSort('amount')}>
            Amount {sortKey === 'amount' ? (sortAsc ? '↑' : '↓') : ''}
          </th>
          <th class="sortable right" onclick={() => toggleSort('confirmations')}>
            Conf. {sortKey === 'confirmations' ? (sortAsc ? '↑' : '↓') : ''}
          </th>
        </tr>
      </thead>
      <tbody>
        {#each filtered as tx}
          <tr class="tx-row" onclick={() => toggleExpand(tx.txid)}>
            <td class="date-col">{formatDate(tx.date)}</td>
            <td>
              <span class="type-badge" class:sent={tx.tx_type === 'sent'}
                class:received={tx.tx_type === 'received'} class:mined={tx.tx_type === 'mined'}>
                {#if tx.tx_type === 'sent'}
                  <ArrowUpRight size={11} />
                {:else if tx.tx_type === 'received'}
                  <ArrowDownLeft size={11} />
                {:else}
                  <Pickaxe size={11} />
                {/if}
                {tx.tx_type}
              </span>
            </td>
            <td class="addr-col">{tx.label || shortenAddress(tx.address)}</td>
            <td class="amount-col"
              class:amount-positive={tx.amount > 0}
              class:amount-negative={tx.amount < 0}
              class:amount-mined={tx.tx_type === 'mined'}>
              {tx.amount > 0 ? '+' : ''}{formatAmount(tx.amount)} I0C
            </td>
            <td class="conf-col">{formatConfirmations(tx.confirmations)}</td>
          </tr>
          {#if expandedTxid === tx.txid}
            <tr class="expanded-row">
              <td colspan="5">
                <div class="tx-details">
                  <div class="detail-row"><span class="detail-label">Transaction ID</span><code class="detail-value">{tx.txid}</code></div>
                  <div class="detail-row"><span class="detail-label">Address</span><code class="detail-value">{tx.address}</code></div>
                  <div class="detail-row"><span class="detail-label">Confirmations</span><span class="detail-value">{tx.confirmations}</span></div>
                  <div class="detail-row"><span class="detail-label">Label</span><span class="detail-value">{tx.label || '(none)'}</span></div>
                </div>
              </td>
            </tr>
          {/if}
        {/each}
      </tbody>
    </table>
    {#if filtered.length === 0}
      <p class="empty-state">No transactions match your filters</p>
    {/if}
  </div>
</div>

<style>
  .tx-view { width: 100%; }
  .page-title { font-size: 24px; font-weight: 600; margin: 0 0 24px; }
  .filters { display: flex; gap: 16px; margin-bottom: 16px; align-items: center; }
  .filter-group { display: flex; gap: 4px; background: var(--bg-secondary); border: 1px solid var(--border); border-radius: var(--radius); padding: 3px; }
  .filter-btn {
    padding: 5px 14px;
    border: none;
    background: transparent;
    border-radius: var(--radius-sm);
    font-size: 12px;
    font-weight: 500;
    text-transform: capitalize;
    cursor: pointer;
    color: var(--text-secondary);
    transition: background 0.15s, color 0.15s, box-shadow 0.15s;
  }
  .filter-btn:hover { color: var(--text-primary); background: var(--bg-hover); }
  .filter-btn.active { background: var(--accent); color: white; box-shadow: var(--shadow-sm); }
  .search-input {
    flex: 1;
    padding: 7px 12px;
    border: 1px solid var(--border);
    border-radius: var(--radius);
    font-size: 13px;
    outline: none;
    transition: border-color 0.15s, box-shadow 0.15s;
  }
  .search-input:focus { border-color: var(--accent); box-shadow: 0 0 0 3px var(--accent-light); }
  .tx-table-wrapper {
    overflow-x: auto;
    border: 1px solid var(--border);
    border-radius: var(--radius-lg);
    box-shadow: var(--shadow-sm);
  }
  .tx-table { width: 100%; border-collapse: collapse; font-size: 13px; }
  .tx-table th { text-align: left; padding: 10px 14px; border-bottom: 1px solid var(--border); font-size: 11px; font-weight: 600; color: var(--text-muted); text-transform: uppercase; letter-spacing: 0.5px; background: var(--bg-secondary); }
  .tx-table th:first-child { border-top-left-radius: var(--radius-lg); }
  .tx-table th:last-child { border-top-right-radius: var(--radius-lg); }
  .tx-table th.right { text-align: right; }
  .tx-table th.sortable { cursor: pointer; }
  .tx-table th.sortable:hover { color: var(--text-primary); }
  .tx-row { cursor: pointer; transition: background 0.1s; }
  .tx-row:hover { background: var(--bg-hover); }
  .tx-table td { padding: 11px 14px; border-bottom: 1px solid var(--border-light); vertical-align: middle; }
  .tx-table tbody tr:last-child td { border-bottom: none; }
  .date-col { white-space: nowrap; color: var(--text-secondary); }
  .addr-col { font-family: var(--font-mono); font-size: 12px; }
  .amount-col { text-align: right; font-family: var(--font-mono); font-weight: 600; }
  .conf-col { text-align: right; font-size: 12px; color: var(--text-muted); }
  .type-badge {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    font-size: 11px;
    font-weight: 600;
    text-transform: uppercase;
    padding: 3px 8px;
    border-radius: var(--radius-sm);
    letter-spacing: 0.4px;
  }
  .type-badge.sent { background: var(--danger-light); color: var(--danger); }
  .type-badge.received { background: var(--success-light); color: var(--success); }
  .type-badge.mined { background: var(--mined-light); color: var(--mined); }
  .expanded-row td { background: var(--bg-secondary); padding: 0; }
  .tx-details { padding: 16px 24px; border-left: 3px solid var(--accent); margin-left: 2px; }
  .detail-row { display: flex; gap: 16px; padding: 5px 0; }
  .detail-label { width: 140px; font-size: 12px; color: var(--text-muted); font-weight: 500; }
  .detail-value { font-size: 12px; word-break: break-all; font-family: var(--font-mono); }
  .empty-state { color: var(--text-muted); font-style: italic; text-align: center; padding: 40px 32px; margin: 0; }
</style>
