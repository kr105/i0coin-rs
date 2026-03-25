<script lang="ts">
  import { balanceStore } from '$lib/stores/balance';
  import { transactionsStore } from '$lib/stores/transactions';
  import { blockchainStore, isSynced } from '$lib/stores/sync';
  import { miningStore } from '$lib/stores/mining';
  import { formatAmount, formatDate, formatHashrate, formatSyncPercent, shortenAddress } from '$lib/utils/format';

  const recentTxs = $derived($transactionsStore.slice(0, 10));
</script>

<div class="overview">
  <h1 class="page-title">Overview</h1>

  {#if !$isSynced}
    <div class="sync-banner">
      <div class="sync-banner-bar">
        <div class="sync-banner-fill" style="width: {$blockchainStore.sync_progress * 100}%"></div>
      </div>
      <p class="sync-banner-text">
        Synchronizing... {formatSyncPercent($blockchainStore.sync_progress)} --
        Block {$blockchainStore.blocks.toLocaleString()}
      </p>
    </div>
  {/if}

  <div class="balance-section">
    <div class="balance-card balance-main">
      <span class="balance-label">Confirmed Balance</span>
      <span class="balance-value">{formatAmount($balanceStore.confirmed)} I0C</span>
    </div>
    {#if $balanceStore.unconfirmed !== 0}
      <div class="balance-card">
        <span class="balance-label">Unconfirmed</span>
        <span class="balance-value balance-pending">
          {$balanceStore.unconfirmed > 0 ? '+' : ''}{formatAmount($balanceStore.unconfirmed)} I0C
        </span>
      </div>
    {/if}
    {#if $balanceStore.immature > 0}
      <div class="balance-card">
        <span class="balance-label">Immature</span>
        <span class="balance-value balance-immature">{formatAmount($balanceStore.immature)} I0C</span>
      </div>
    {/if}
  </div>

  {#if $miningStore.active}
    <div class="mining-section">
      <h2 class="section-title">Mining</h2>
      <div class="mining-stats">
        <div class="stat">
          <span class="stat-label">Hashrate</span>
          <span class="stat-value">{formatHashrate($miningStore.hashrate)}</span>
        </div>
        <div class="stat">
          <span class="stat-label">Blocks Found</span>
          <span class="stat-value">{$miningStore.blocks_found}</span>
        </div>
      </div>
    </div>
  {/if}

  <div class="recent-section">
    <h2 class="section-title">Recent Transactions</h2>
    {#if recentTxs.length === 0}
      <p class="empty-state">No transactions yet</p>
    {:else}
      <div class="tx-list">
        {#each recentTxs as tx}
          <div class="tx-row">
            <div class="tx-left">
              <span class="tx-type" class:sent={tx.tx_type === 'sent'}
                class:received={tx.tx_type === 'received'} class:mined={tx.tx_type === 'mined'}>
                {tx.tx_type}
              </span>
              <span class="tx-address">{tx.label || shortenAddress(tx.address)}</span>
            </div>
            <div class="tx-right">
              <span class="tx-amount"
                class:amount-positive={tx.amount > 0}
                class:amount-negative={tx.amount < 0}
                class:amount-mined={tx.tx_type === 'mined'}>
                {tx.amount > 0 ? '+' : ''}{formatAmount(tx.amount)} I0C
              </span>
              <span class="tx-date">{formatDate(tx.date)}</span>
            </div>
          </div>
        {/each}
      </div>
    {/if}
  </div>
</div>

<style>
  .overview { max-width: 800px; }
  .page-title { font-size: 24px; font-weight: 600; margin: 0 0 24px; }
  .sync-banner { background: var(--bg-secondary); border: 1px solid var(--accent); border-radius: 8px; padding: 16px; margin-bottom: 24px; }
  .sync-banner-bar { width: 100%; height: 6px; background: var(--bg-active); border-radius: 3px; overflow: hidden; margin-bottom: 8px; }
  .sync-banner-fill { height: 100%; background: var(--accent); transition: width 0.5s ease; }
  .sync-banner-text { margin: 0; font-size: 13px; color: var(--text-secondary); }
  .balance-section { display: flex; gap: 16px; margin-bottom: 32px; }
  .balance-card { background: var(--bg-secondary); border: 1px solid var(--border); border-radius: 8px; padding: 20px 24px; display: flex; flex-direction: column; gap: 6px; }
  .balance-main { flex: 1; }
  .balance-label { font-size: 13px; color: var(--text-muted); font-weight: 500; }
  .balance-value { font-size: 28px; font-weight: 700; font-family: var(--font-mono); letter-spacing: -0.5px; }
  .balance-pending { color: var(--warning); font-size: 20px; }
  .balance-immature { color: var(--text-muted); font-size: 20px; }
  .section-title { font-size: 16px; font-weight: 600; margin: 0 0 12px; color: var(--text-secondary); }
  .mining-section { margin-bottom: 32px; }
  .mining-stats { display: flex; gap: 32px; }
  .stat { display: flex; flex-direction: column; gap: 2px; }
  .stat-label { font-size: 12px; color: var(--text-muted); }
  .stat-value { font-size: 18px; font-weight: 600; font-family: var(--font-mono); }
  .tx-list { display: flex; flex-direction: column; }
  .tx-row { display: flex; justify-content: space-between; align-items: center; padding: 10px 0; border-bottom: 1px solid var(--border); }
  .tx-row:last-child { border-bottom: none; }
  .tx-left, .tx-right { display: flex; align-items: center; gap: 12px; }
  .tx-right { flex-direction: column; align-items: flex-end; gap: 2px; }
  .tx-type { font-size: 11px; font-weight: 600; text-transform: uppercase; padding: 2px 8px; border-radius: 3px; letter-spacing: 0.5px; }
  .tx-type.sent { background: #fce4e4; color: var(--danger); }
  .tx-type.received { background: #d3f9d8; color: var(--success); }
  .tx-type.mined { background: #e5dbff; color: var(--mined); }
  .tx-address { font-size: 14px; color: var(--text-secondary); font-family: var(--font-mono); }
  .tx-amount { font-size: 14px; font-weight: 600; font-family: var(--font-mono); }
  .tx-date { font-size: 12px; color: var(--text-muted); }
  .empty-state { color: var(--text-muted); font-style: italic; }
</style>
