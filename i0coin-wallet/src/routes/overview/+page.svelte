<script lang="ts">
  import { balanceStore } from '$lib/stores/balance';
  import { transactionsStore } from '$lib/stores/transactions';
  import { blockchainStore, isSynced } from '$lib/stores/sync';
  import { miningStore } from '$lib/stores/mining';
  import { formatAmount, formatDate, formatHashrate, formatSyncPercent, shortenAddress } from '$lib/utils/format';
  import { ArrowUpRight, ArrowDownLeft, Pickaxe, Loader, Clock } from 'lucide-svelte';

  const recentTxs = $derived($transactionsStore.slice(0, 10));
</script>

<div class="overview">
  <h1 class="page-title">Overview</h1>

  {#if !$isSynced}
    <div class="sync-banner">
      <div class="sync-banner-top">
        <Loader size={16} class="spin" />
        <span class="sync-label">Synchronizing blockchain...</span>
        <span class="sync-percent">{formatSyncPercent($blockchainStore.sync_progress)}</span>
      </div>
      <div class="sync-banner-bar">
        <div class="sync-banner-fill" style="width: {$blockchainStore.sync_progress * 100}%"></div>
      </div>
      <p class="sync-banner-text">
        Block {$blockchainStore.blocks.toLocaleString()}
      </p>
    </div>
  {/if}

  <div class="balance-section">
    <div class="balance-card balance-main">
      <span class="balance-label">Confirmed Balance</span>
      <span class="balance-value">{formatAmount($balanceStore.confirmed)}</span>
      <span class="balance-unit">I0C</span>
    </div>
    {#if $balanceStore.unconfirmed !== 0}
      <div class="balance-card balance-secondary">
        <div class="balance-icon pending-icon">
          <Clock size={16} />
        </div>
        <span class="balance-label">Unconfirmed</span>
        <span class="balance-value-sm balance-pending">
          {$balanceStore.unconfirmed > 0 ? '+' : ''}{formatAmount($balanceStore.unconfirmed)} I0C
        </span>
      </div>
    {/if}
    {#if $balanceStore.immature > 0}
      <div class="balance-card balance-secondary">
        <div class="balance-icon immature-icon">
          <Pickaxe size={16} />
        </div>
        <span class="balance-label">Immature</span>
        <span class="balance-value-sm balance-immature">{formatAmount($balanceStore.immature)} I0C</span>
      </div>
    {/if}
  </div>

  {#if $miningStore.active}
    <div class="mining-section">
      <h2 class="section-title">Mining</h2>
      <div class="mining-card">
        <div class="mining-stat">
          <span class="mining-stat-label">Hashrate</span>
          <span class="mining-stat-value">{formatHashrate($miningStore.hashrate)}</span>
        </div>
        <div class="mining-divider"></div>
        <div class="mining-stat">
          <span class="mining-stat-label">Blocks Found</span>
          <span class="mining-stat-value">{$miningStore.blocks_found}</span>
        </div>
      </div>
    </div>
  {/if}

  <div class="recent-section">
    <h2 class="section-title">Recent Transactions</h2>
    {#if recentTxs.length === 0}
      <div class="empty-state">
        <p>No transactions yet</p>
      </div>
    {:else}
      <div class="tx-list">
        {#each recentTxs as tx}
          <div class="tx-row">
            <div class="tx-icon-wrapper"
              class:tx-icon-sent={tx.tx_type === 'sent'}
              class:tx-icon-received={tx.tx_type === 'received'}
              class:tx-icon-mined={tx.tx_type === 'mined'}>
              {#if tx.tx_type === 'sent'}
                <ArrowUpRight size={16} />
              {:else if tx.tx_type === 'received'}
                <ArrowDownLeft size={16} />
              {:else}
                <Pickaxe size={16} />
              {/if}
            </div>
            <div class="tx-info">
              <span class="tx-primary">{tx.label || shortenAddress(tx.address)}</span>
              <span class="tx-secondary">{formatDate(tx.date)}</span>
            </div>
            <div class="tx-amount-col">
              <span class="tx-amount"
                class:amount-positive={tx.amount > 0}
                class:amount-negative={tx.amount < 0}
                class:amount-mined={tx.tx_type === 'mined'}>
                {tx.amount > 0 ? '+' : ''}{formatAmount(tx.amount)} I0C
              </span>
              <span class="tx-conf">
                {tx.confirmations === 0 ? 'Pending' : `${tx.confirmations} conf.`}
              </span>
            </div>
          </div>
        {/each}
      </div>
    {/if}
  </div>
</div>

<style>
  .overview { width: 100%; }

  .page-title {
    font-size: 22px;
    font-weight: 700;
    margin: 0 0 24px;
    letter-spacing: -0.3px;
  }

  /* Sync banner */
  .sync-banner {
    background: var(--accent-light, #eff6ff);
    border: 1px solid rgba(198, 150, 12, 0.2);
    border-radius: var(--radius-lg, 12px);
    padding: 16px 20px;
    margin-bottom: 24px;
  }

  .sync-banner-top {
    display: flex;
    align-items: center;
    gap: 8px;
    margin-bottom: 10px;
  }

  .sync-label { font-size: 13px; font-weight: 600; color: var(--accent); }
  .sync-percent { margin-left: auto; font-size: 13px; font-weight: 700; color: var(--accent); font-family: var(--font-mono); }

  .sync-banner-bar {
    width: 100%;
    height: 4px;
    background: rgba(198, 150, 12, 0.1);
    border-radius: 2px;
    overflow: hidden;
  }

  .sync-banner-fill {
    height: 100%;
    background: var(--accent);
    border-radius: 2px;
    transition: width 0.5s ease;
  }

  .sync-banner-text {
    margin: 8px 0 0;
    font-size: 12px;
    color: var(--text-muted);
    font-family: var(--font-mono);
  }

  /* Balance */
  .balance-section {
    display: flex;
    flex-wrap: wrap;
    gap: 12px;
    margin-bottom: 32px;
  }

  .balance-card {
    background: var(--bg-primary);
    border: 1px solid var(--border);
    border-radius: var(--radius-lg, 12px);
    padding: 20px 24px;
    display: flex;
    flex-direction: column;
    gap: 4px;
    box-shadow: var(--shadow-sm, 0 1px 2px rgba(0,0,0,0.05));
    transition: box-shadow 0.2s ease;
  }

  .balance-card:hover {
    box-shadow: var(--shadow-md, 0 4px 6px rgba(0,0,0,0.07));
  }

  .balance-main {
    flex: 1 1 300px;
    min-width: 0;
    background: linear-gradient(135deg, #fdfcf8 0%, #fdf8ec 100%);
    border-color: rgba(198, 150, 12, 0.25);
  }

  .balance-secondary {
    min-width: 160px;
  }

  .balance-icon {
    width: 28px;
    height: 28px;
    border-radius: 8px;
    display: flex;
    align-items: center;
    justify-content: center;
    margin-bottom: 4px;
  }

  .pending-icon { background: var(--warning-light, #fffbeb); color: var(--warning); }
  .immature-icon { background: var(--mined-light, #f5f3ff); color: var(--mined); }

  .balance-label {
    font-size: 12px;
    color: var(--text-muted);
    font-weight: 500;
    text-transform: uppercase;
    letter-spacing: 0.5px;
  }

  .balance-value {
    font-size: 32px;
    font-weight: 700;
    font-family: var(--font-mono);
    letter-spacing: -1px;
    line-height: 1.1;
  }

  .balance-unit {
    font-size: 14px;
    color: var(--text-muted);
    font-weight: 500;
    margin-top: 2px;
  }

  .balance-value-sm {
    font-size: 18px;
    font-weight: 700;
    font-family: var(--font-mono);
    letter-spacing: -0.5px;
  }

  .balance-pending { color: var(--warning); }
  .balance-immature { color: var(--mined); }

  /* Mining */
  .section-title {
    font-size: 14px;
    font-weight: 600;
    margin: 0 0 12px;
    color: var(--text-muted);
    text-transform: uppercase;
    letter-spacing: 0.5px;
  }

  .mining-section { margin-bottom: 32px; }

  .mining-card {
    display: flex;
    align-items: center;
    gap: 24px;
    background: var(--mined-light, #f5f3ff);
    border: 1px solid rgba(198, 150, 12, 0.12);
    border-radius: var(--radius, 8px);
    padding: 16px 20px;
  }

  .mining-stat { display: flex; flex-direction: column; gap: 2px; }
  .mining-stat-label { font-size: 11px; color: var(--text-muted); font-weight: 500; text-transform: uppercase; letter-spacing: 0.5px; }
  .mining-stat-value { font-size: 20px; font-weight: 700; font-family: var(--font-mono); color: var(--mined); }
  .mining-divider { width: 1px; height: 36px; background: rgba(198, 150, 12, 0.2); }

  /* Transactions */
  .tx-list {
    display: flex;
    flex-direction: column;
    background: var(--bg-primary);
    border: 1px solid var(--border);
    border-radius: var(--radius-lg, 12px);
    overflow: hidden;
    box-shadow: var(--shadow-sm, 0 1px 2px rgba(0,0,0,0.05));
  }

  .tx-row {
    display: flex;
    align-items: center;
    gap: 12px;
    padding: 12px 16px;
    border-bottom: 1px solid var(--border-light, #f1f5f9);
    transition: background 0.1s ease;
  }

  .tx-row:last-child { border-bottom: none; }
  .tx-row:hover { background: var(--bg-hover, #f1f5f9); }

  .tx-icon-wrapper {
    width: 36px;
    height: 36px;
    border-radius: 10px;
    display: flex;
    align-items: center;
    justify-content: center;
    flex-shrink: 0;
  }

  .tx-icon-sent { background: var(--danger-light, #fef2f2); color: var(--danger); }
  .tx-icon-received { background: var(--success-light, #f0fdf4); color: var(--success); }
  .tx-icon-mined { background: var(--mined-light, #f5f3ff); color: var(--mined); }

  .tx-info {
    flex: 1;
    display: flex;
    flex-direction: column;
    gap: 1px;
    min-width: 0;
  }

  .tx-primary {
    font-size: 13px;
    font-weight: 500;
    color: var(--text-primary);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .tx-secondary {
    font-size: 11px;
    color: var(--text-muted);
  }

  .tx-amount-col {
    text-align: right;
    display: flex;
    flex-direction: column;
    gap: 1px;
    flex-shrink: 0;
  }

  .tx-amount {
    font-size: 13px;
    font-weight: 600;
    font-family: var(--font-mono);
  }

  .tx-conf {
    font-size: 11px;
    color: var(--text-muted);
  }

  .empty-state {
    text-align: center;
    padding: 40px;
    color: var(--text-muted);
    background: var(--bg-secondary);
    border-radius: var(--radius, 8px);
    border: 1px dashed var(--border);
  }

  :global(.spin) {
    animation: spin 1.5s linear infinite;
    color: var(--accent);
  }

  @keyframes spin {
    from { transform: rotate(0deg); }
    to { transform: rotate(360deg); }
  }
</style>
