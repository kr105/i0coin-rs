<script lang="ts">
  import QrCode from '$lib/components/QrCode.svelte';
  import { getNewAddress } from '$lib/utils/tauri';
  import type { AddressInfo } from '$lib/types';

  let currentAddress = $state<AddressInfo | null>(null);
  let label = $state('');
  let addresses = $state<Array<{ address: string; label: string }>>([]);
  let copied = $state(false);

  async function generateAddress() {
    currentAddress = await getNewAddress(label || undefined);
    addresses = [{ address: currentAddress.address, label }, ...addresses];
    label = '';
  }

  async function copyAddress(addr: string) {
    await navigator.clipboard.writeText(addr);
    copied = true;
    setTimeout(() => copied = false, 2000);
  }
</script>

<div class="receive-view">
  <h1 class="page-title">Receive</h1>

  <div class="receive-layout">
    <div class="receive-main">
      <div class="form-group">
        <label class="form-label">Label (optional)</label>
        <input type="text" class="label-input" placeholder="e.g. Donation" bind:value={label} />
      </div>
      <button class="generate-btn" onclick={generateAddress}>Generate New Address</button>
      {#if currentAddress}
        <div class="current-address">
          <div class="address-display">
            <code class="address-text">{currentAddress.address}</code>
            <button class="copy-btn" onclick={() => copyAddress(currentAddress!.address)}>
              {copied ? 'Copied!' : 'Copy'}
            </button>
          </div>
        </div>
      {/if}
    </div>
    <div class="qr-section">
      <QrCode value={currentAddress?.address ?? ''} />
    </div>
  </div>

  {#if addresses.length > 0}
    <div class="previous-section">
      <h2 class="section-title">Previous Addresses</h2>
      <div class="address-list">
        {#each addresses as addr}
          <div class="address-row">
            <code class="address-text-sm">{addr.address}</code>
            {#if addr.label}
              <span class="address-label-tag">{addr.label}</span>
            {/if}
            <button class="copy-btn-sm" onclick={() => copyAddress(addr.address)}>Copy</button>
          </div>
        {/each}
      </div>
    </div>
  {/if}
</div>

<style>
  .receive-view { max-width: 700px; }
  .page-title { font-size: 24px; font-weight: 600; margin: 0 0 24px; }
  .receive-layout { display: flex; gap: 32px; align-items: flex-start; }
  .receive-main { flex: 1; display: flex; flex-direction: column; gap: 16px; }
  .form-group { display: flex; flex-direction: column; gap: 6px; }
  .form-label { font-size: 13px; font-weight: 600; color: var(--text-secondary); }
  .label-input { padding: 10px 12px; border: 1px solid var(--border); border-radius: 6px; font-size: 14px; outline: none; }
  .label-input:focus { border-color: var(--accent); }
  .generate-btn { padding: 10px 20px; background: var(--accent); color: white; border: none; border-radius: 6px; font-size: 14px; font-weight: 600; cursor: pointer; align-self: flex-start; }
  .generate-btn:hover { background: var(--accent-hover); }
  .current-address { background: var(--bg-secondary); border: 1px solid var(--border); border-radius: 8px; padding: 16px; }
  .address-display { display: flex; align-items: center; gap: 12px; }
  .address-text { font-size: 13px; word-break: break-all; flex: 1; color: var(--text-primary); }
  .copy-btn { padding: 6px 14px; border: 1px solid var(--border); border-radius: 4px; background: white; cursor: pointer; font-size: 12px; font-weight: 500; white-space: nowrap; }
  .copy-btn:hover { background: var(--bg-hover); }
  .previous-section { margin-top: 32px; }
  .section-title { font-size: 16px; font-weight: 600; margin: 0 0 12px; color: var(--text-secondary); }
  .address-list { display: flex; flex-direction: column; }
  .address-row { display: flex; align-items: center; gap: 12px; padding: 8px 0; border-bottom: 1px solid var(--border); }
  .address-row:last-child { border-bottom: none; }
  .address-text-sm { font-size: 12px; flex: 1; word-break: break-all; color: var(--text-secondary); }
  .address-label-tag { font-size: 11px; background: var(--bg-active); padding: 2px 8px; border-radius: 3px; }
  .copy-btn-sm { padding: 4px 10px; border: 1px solid var(--border); border-radius: 4px; background: white; cursor: pointer; font-size: 11px; }
</style>
