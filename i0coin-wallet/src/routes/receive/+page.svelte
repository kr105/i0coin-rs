<script lang="ts">
  import QrCode from '$lib/components/QrCode.svelte';
  import { getNewAddress } from '$lib/utils/tauri';
  import type { AddressInfo } from '$lib/types';
  import { Copy, Check } from 'lucide-svelte';

  let currentAddress = $state<AddressInfo | null>(null);
  let label = $state('');
  let addresses = $state<Array<{ address: string; label: string }>>([]);
  let copied = $state(false);
  let copiedAddr = $state('');

  async function generateAddress() {
    currentAddress = await getNewAddress(label || undefined);
    addresses = [{ address: currentAddress.address, label }, ...addresses];
    label = '';
  }

  async function copyAddress(addr: string) {
    await navigator.clipboard.writeText(addr);
    copiedAddr = addr;
    copied = true;
    setTimeout(() => { copied = false; copiedAddr = ''; }, 2000);
  }
</script>

<div class="receive-view">
  <h1 class="page-title">Receive</h1>

  <div class="receive-layout">
    <div class="receive-main">
      <div class="form-group">
        <label class="form-label" for="address-label">Label (optional)</label>
        <input id="address-label" type="text" class="label-input" placeholder="e.g. Donation" bind:value={label} />
      </div>
      <button class="generate-btn" onclick={generateAddress}>Generate New Address</button>
      {#if currentAddress}
        <div class="current-address">
          <div class="address-display">
            <code class="address-text">{currentAddress.address}</code>
            <button class="copy-btn" onclick={() => copyAddress(currentAddress!.address)}
              title={copied && copiedAddr === currentAddress.address ? 'Copied' : 'Copy address'}>
              {#if copied && copiedAddr === currentAddress.address}
                <Check size={14} />
                <span>Copied</span>
              {:else}
                <Copy size={14} />
                <span>Copy</span>
              {/if}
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
            <button class="copy-btn-sm" onclick={() => copyAddress(addr.address)}
              title={copied && copiedAddr === addr.address ? 'Copied' : 'Copy'}>
              {#if copied && copiedAddr === addr.address}
                <Check size={12} />
              {:else}
                <Copy size={12} />
              {/if}
              <span>{copied && copiedAddr === addr.address ? 'Copied' : 'Copy'}</span>
            </button>
          </div>
        {/each}
      </div>
    </div>
  {/if}
</div>

<style>
  .receive-view { width: 100%; }
  .page-title { font-size: 24px; font-weight: 600; margin: 0 0 24px; }
  .receive-layout { display: flex; flex-wrap: wrap; gap: 32px; align-items: flex-start; }
  .receive-main { flex: 1 1 320px; min-width: 0; display: flex; flex-direction: column; gap: 16px; }
  .form-group { display: flex; flex-direction: column; gap: 6px; }
  .form-label { font-size: 13px; font-weight: 600; color: var(--text-secondary); }
  .label-input { padding: 10px 12px; border: 1px solid var(--border); border-radius: var(--radius-sm); font-size: 14px; outline: none; transition: border-color 0.15s; }
  .label-input:focus { border-color: var(--accent); box-shadow: 0 0 0 3px var(--accent-light); }
  .generate-btn {
    padding: 10px 20px;
    background: var(--accent);
    color: white;
    border: none;
    border-radius: var(--radius);
    font-size: 14px;
    font-weight: 600;
    cursor: pointer;
    align-self: flex-start;
    box-shadow: var(--shadow-sm);
    transition: background 0.15s, box-shadow 0.15s, transform 0.1s;
  }
  .generate-btn:hover {
    background: var(--accent-hover);
    box-shadow: var(--shadow-md);
    transform: translateY(-1px);
  }
  .generate-btn:active { transform: translateY(0); box-shadow: var(--shadow-sm); }
  .current-address {
    background: var(--bg-secondary);
    border: 1px solid var(--border);
    border-radius: var(--radius-lg);
    padding: 16px;
    box-shadow: var(--shadow-sm);
  }
  .address-display { display: flex; align-items: center; gap: 12px; }
  .address-text { font-size: 13px; word-break: break-all; flex: 1; color: var(--text-primary); }
  .copy-btn {
    display: flex;
    align-items: center;
    gap: 5px;
    padding: 6px 12px;
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    background: var(--bg-primary);
    cursor: pointer;
    font-size: 12px;
    font-weight: 500;
    white-space: nowrap;
    color: var(--text-secondary);
    transition: background 0.15s, color 0.15s, border-color 0.15s;
  }
  .copy-btn:hover { background: var(--accent-light); color: var(--accent); border-color: var(--accent); }
  .previous-section { margin-top: 32px; }
  .section-title { font-size: 16px; font-weight: 600; margin: 0 0 12px; color: var(--text-secondary); }
  .address-list { display: flex; flex-direction: column; border: 1px solid var(--border); border-radius: var(--radius); overflow: hidden; }
  .address-row {
    display: flex;
    align-items: center;
    gap: 12px;
    padding: 10px 12px;
    border-bottom: 1px solid var(--border);
    transition: background 0.1s;
  }
  .address-row:last-child { border-bottom: none; }
  .address-row:hover { background: var(--bg-secondary); }
  .address-text-sm { font-size: 12px; flex: 1; word-break: break-all; color: var(--text-secondary); }
  .address-label-tag { font-size: 11px; background: var(--bg-active); padding: 2px 8px; border-radius: var(--radius-sm); }
  .copy-btn-sm {
    display: flex;
    align-items: center;
    gap: 4px;
    padding: 4px 10px;
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    background: var(--bg-primary);
    cursor: pointer;
    font-size: 11px;
    color: var(--text-secondary);
    transition: background 0.15s, color 0.15s, border-color 0.15s;
  }
  .copy-btn-sm:hover { background: var(--accent-light); color: var(--accent); border-color: var(--accent); }
</style>
