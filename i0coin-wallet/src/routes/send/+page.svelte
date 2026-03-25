<script lang="ts">
  import { isSynced } from '$lib/stores/sync';
  import { balanceStore } from '$lib/stores/balance';
  import AddressInput from '$lib/components/AddressInput.svelte';
  import AmountField from '$lib/components/AmountField.svelte';
  import Modal from '$lib/components/Modal.svelte';
  import { previewSend, sendCoins } from '$lib/utils/tauri';
  import { formatAmount } from '$lib/utils/format';
  import type { SendPreview } from '$lib/types';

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
      Send is disabled while the blockchain is syncing. Please wait for synchronization to complete.
    </div>
  {/if}

  <div class="form-section">
    <div class="form-group">
      <label class="form-label">Recipient Address</label>
      <AddressInput bind:value={address} bind:valid={addressValid} />
    </div>

    <div class="form-group">
      <label class="form-label">Amount</label>
      <AmountField bind:value={amount} bind:unit={unit} />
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
  .send-view { max-width: 560px; }
  .page-title { font-size: 24px; font-weight: 600; margin: 0 0 24px; }
  .warning-banner { background: #fff3bf; border: 1px solid var(--warning); border-radius: 6px; padding: 12px 16px; font-size: 13px; color: #744210; margin-bottom: 24px; }
  .form-section { display: flex; flex-direction: column; gap: 20px; }
  .form-group { display: flex; flex-direction: column; gap: 6px; }
  .form-label { font-size: 13px; font-weight: 600; color: var(--text-secondary); }
  .form-hint { font-size: 12px; color: var(--text-muted); }
  .fee-info { font-size: 13px; color: var(--text-muted); font-family: var(--font-mono); }
  .error-msg { color: var(--danger); font-size: 13px; padding: 8px 12px; background: #fce4e4; border-radius: 4px; }
  .send-btn { padding: 12px; background: var(--accent); color: white; border: none; border-radius: 6px; font-size: 15px; font-weight: 600; cursor: pointer; margin-top: 8px; }
  .send-btn:hover:not(:disabled) { background: var(--accent-hover); }
  .send-btn:disabled { opacity: 0.5; cursor: not-allowed; }
  .confirm-details { display: flex; flex-direction: column; gap: 12px; }
  .confirm-row { display: flex; justify-content: space-between; font-size: 14px; }
  .confirm-row.total { font-weight: 700; padding-top: 8px; border-top: 1px solid var(--border); }
  .mono { font-family: var(--font-mono); word-break: break-all; max-width: 320px; text-align: right; }
  .btn-secondary { padding: 8px 16px; border: 1px solid var(--border); border-radius: 6px; background: var(--bg-secondary); cursor: pointer; font-weight: 500; }
  .btn-primary { padding: 8px 16px; border: none; border-radius: 6px; background: var(--accent); color: white; cursor: pointer; font-weight: 500; }
</style>
