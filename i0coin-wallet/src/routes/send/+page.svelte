<script lang="ts">
  import { isSynced } from '$lib/stores/sync';
  import { balanceStore } from '$lib/stores/balance';
  import AddressInput from '$lib/components/AddressInput.svelte';
  import AmountField from '$lib/components/AmountField.svelte';
  import Modal from '$lib/components/Modal.svelte';
  import { previewSend, sendCoins } from '$lib/utils/tauri';
  import { formatAmount } from '$lib/utils/format';
  import type { SendPreview } from '$lib/types';
  import { AlertTriangle } from 'lucide-svelte';

  let address = $state('');
  let addressValid = $state<boolean | null>(null);
  let amount = $state(0);
  let unit = $state<'I0C' | 'sat'>('I0C');
  let preview = $state<SendPreview | null>(null);
  let showConfirm = $state(false);
  let error = $state('');

  const canSend = $derived(
    $isSynced && addressValid === true && amount > 0 && amount <= $balanceStore.confirmed
  );

  async function handlePreview() {
    error = '';
    try {
      preview = await previewSend(address, amount);
      showConfirm = true;
    } catch (e) {
      error = String(e);
    }
  }

  async function handleConfirm() {
    if (!preview) return;
    try {
      await sendCoins(address, amount, preview.utxo_snapshot_hash);
      showConfirm = false;
      preview = null;
      address = '';
      amount = 0;
      error = '';
    } catch (e) {
      error = String(e);
      showConfirm = false;
    }
  }
</script>

<div class="send-view">
  <h1 class="page-title">Send</h1>

  {#if !$isSynced}
    <div class="warning-banner">
      <AlertTriangle size={16} />
      Send is disabled while the blockchain is syncing. Please wait for synchronization to complete.
    </div>
  {/if}

  <div class="form-section">
    <div class="form-group">
      <label class="form-label" for="recipient-address">Recipient Address</label>
      <AddressInput bind:value={address} bind:valid={addressValid} id="recipient-address" />
    </div>

    <div class="form-group">
      <label class="form-label" for="send-amount">Amount</label>
      <AmountField bind:value={amount} bind:unit={unit} id="send-amount" />
      <span class="form-hint">Available: {formatAmount($balanceStore.confirmed)} I0C</span>
    </div>

    <div class="form-group">
      <span class="fee-info">Fee: {formatAmount(1_000_000)} I0C (fixed)</span>
    </div>

    {#if error}
      <div class="error-msg">{error}</div>
    {/if}

    <button class="send-btn" disabled={!canSend} onclick={handlePreview}
      title={!$isSynced ? 'Sync must complete before sending' : ''}>
      Send
    </button>
  </div>

  <Modal open={showConfirm} title="Confirm Transaction" onClose={() => showConfirm = false}>
    {#snippet children()}
      {#if preview}
        <div class="confirm-details">
          <div class="confirm-row"><span>To</span><span class="mono">{address}</span></div>
          <div class="confirm-row"><span>Amount</span><span class="mono">{formatAmount(amount)} I0C</span></div>
          <div class="confirm-row"><span>Fee</span><span class="mono">{formatAmount(preview.fee)} I0C</span></div>
          <div class="confirm-row total"><span>Total</span><span class="mono">{formatAmount(preview.total)} I0C</span></div>
          <div class="confirm-row"><span>Inputs</span><span>{preview.input_count}</span></div>
          <div class="confirm-row"><span>Change</span><span class="mono">{formatAmount(preview.change)} I0C</span></div>
        </div>
      {/if}
    {/snippet}
    {#snippet footer()}
      <button class="btn-secondary" onclick={() => showConfirm = false}>Cancel</button>
      <button class="btn-primary" onclick={handleConfirm}>Confirm Send</button>
    {/snippet}
  </Modal>
</div>

<style>
  .send-view { width: 100%; }
  .page-title { font-size: 24px; font-weight: 600; margin: 0 0 24px; }
  .warning-banner {
    display: flex;
    align-items: flex-start;
    gap: 10px;
    background: var(--warning-light);
    border: 1px solid var(--warning);
    border-radius: var(--radius);
    padding: 12px 16px;
    font-size: 13px;
    color: #744210;
    margin-bottom: 24px;
  }
  .warning-banner :global(svg) { flex-shrink: 0; margin-top: 1px; color: var(--warning); }
  .form-section { display: flex; flex-direction: column; gap: 24px; }
  .form-group { display: flex; flex-direction: column; gap: 6px; }
  .form-label { font-size: 13px; font-weight: 600; color: var(--text-secondary); }
  .form-hint { font-size: 12px; color: var(--text-muted); }
  .fee-info { font-size: 13px; color: var(--text-muted); font-family: var(--font-mono); }
  .error-msg { color: var(--danger); font-size: 13px; padding: 10px 14px; background: var(--danger-light); border-radius: var(--radius-sm); border: 1px solid var(--danger); }
  .send-btn {
    padding: 13px 20px;
    background: var(--accent);
    color: white;
    border: none;
    border-radius: var(--radius);
    font-size: 15px;
    font-weight: 600;
    cursor: pointer;
    margin-top: 8px;
    box-shadow: var(--shadow-sm);
    transition: background 0.15s, box-shadow 0.15s, transform 0.1s;
  }
  .send-btn:hover:not(:disabled) {
    background: var(--accent-hover);
    box-shadow: var(--shadow-md);
    transform: translateY(-1px);
  }
  .send-btn:active:not(:disabled) { transform: translateY(0); box-shadow: var(--shadow-sm); }
  .send-btn:disabled { opacity: 0.5; cursor: not-allowed; }
  .confirm-details {
    display: flex;
    flex-direction: column;
    gap: 0;
    background: var(--bg-secondary);
    border: 1px solid var(--border-light);
    border-radius: var(--radius);
    overflow: hidden;
  }
  .confirm-row {
    display: flex;
    justify-content: space-between;
    font-size: 14px;
    padding: 10px 14px;
    border-bottom: 1px solid var(--border-light);
  }
  .confirm-row:last-child { border-bottom: none; }
  .confirm-row span:first-child { color: var(--text-muted); }
  .confirm-row.total { font-weight: 700; background: var(--bg-active); }
  .confirm-row.total span:first-child { color: var(--text-primary); }
  .mono { font-family: var(--font-mono); word-break: break-all; max-width: 320px; text-align: right; }
  .btn-secondary { padding: 8px 16px; border: 1px solid var(--border); border-radius: var(--radius-sm); background: var(--bg-secondary); cursor: pointer; font-weight: 500; transition: background 0.15s; }
  .btn-secondary:hover { background: var(--bg-hover); }
  .btn-primary { padding: 8px 16px; border: none; border-radius: var(--radius-sm); background: var(--accent); color: white; cursor: pointer; font-weight: 500; transition: background 0.15s; }
  .btn-primary:hover { background: var(--accent-hover); }
</style>
