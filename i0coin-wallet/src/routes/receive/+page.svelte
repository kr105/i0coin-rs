<script lang="ts">
  import { onMount } from 'svelte';
  import QrCode from '$lib/components/QrCode.svelte';
  import { getNewAddress, listAddresses, updateAddressLabel } from '$lib/utils/tauri';
  import type { AddressInfo } from '$lib/types';
  import { Copy, Check, Pencil, Trash2, Eye } from 'lucide-svelte';
  import { goto } from '$app/navigation';

  let label = $state('');
  let addresses = $state<AddressInfo[]>([]);
  let selectedAddr = $state('');
  let copied = $state(false);
  let copiedAddr = $state('');

  // Edit state
  let editingAddr = $state('');
  let editLabel = $state('');

  // Confirm delete state
  let confirmDeleteAddr = $state('');

  onMount(async () => {
    addresses = await listAddresses();
  });

  async function generateAddress() {
    const addr = await getNewAddress(label || undefined);
    addresses = [addr, ...addresses];
    selectedAddr = addr.address;
    label = '';
  }

  async function copyAddress(addr: string) {
    await navigator.clipboard.writeText(addr);
    copiedAddr = addr;
    copied = true;
    setTimeout(() => { copied = false; copiedAddr = ''; }, 2000);
  }

  function startEdit(addr: AddressInfo) {
    editingAddr = addr.address;
    editLabel = addr.label;
    confirmDeleteAddr = '';
  }

  function cancelEdit() {
    editingAddr = '';
    editLabel = '';
  }

  async function saveEdit(addr: string) {
    await updateAddressLabel(addr, editLabel);
    addresses = addresses.map(a =>
      a.address === addr ? { ...a, label: editLabel } : a
    );
    editingAddr = '';
    editLabel = '';
  }

  async function confirmDeleteLabel(addr: string) {
    await updateAddressLabel(addr, '');
    addresses = addresses.map(a =>
      a.address === addr ? { ...a, label: '' } : a
    );
    confirmDeleteAddr = '';
  }
</script>

<div class="receive-view">
  <div class="top-section">
    <div class="top-left">
      <h1 class="page-title">Receive</h1>
      <div class="form-group">
        <label class="form-label" for="address-label">Label (optional)</label>
        <input id="address-label" type="text" class="label-input" placeholder="e.g. Donation" bind:value={label} />
      </div>
      <button class="generate-btn" onclick={generateAddress}>Generate New Address</button>
    </div>
    <div class="qr-section">
      <QrCode value={selectedAddr} />
    </div>
  </div>

  {#if addresses.length > 0}
    <div class="addresses-section">
      <h2 class="section-title">Addresses</h2>
      <div class="address-list">
        {#each addresses as addr}
          <div class="address-row" class:selected={selectedAddr === addr.address}
            onclick={() => selectedAddr = selectedAddr === addr.address ? '' : addr.address}
            role="button" tabindex="0"
            onkeydown={(e: KeyboardEvent) => { if (e.key === 'Enter' || e.key === ' ') selectedAddr = selectedAddr === addr.address ? '' : addr.address; }}>
            <code class="address-text-sm">{addr.address}</code>
            {#if editingAddr === addr.address}
              <div class="edit-inline" onclick={(e: MouseEvent) => e.stopPropagation()}>
                <input type="text" class="edit-input" bind:value={editLabel}
                  onkeydown={(e: KeyboardEvent) => { if (e.key === 'Enter') saveEdit(addr.address); if (e.key === 'Escape') cancelEdit(); }}
                  placeholder="Label" />
                <button class="action-btn save" onclick={() => saveEdit(addr.address)}>Save</button>
                <button class="action-btn cancel" onclick={cancelEdit}>Cancel</button>
              </div>
            {:else if confirmDeleteAddr === addr.address}
              <div class="confirm-inline" onclick={(e: MouseEvent) => e.stopPropagation()}>
                <span class="confirm-text">Remove label?</span>
                <button class="action-btn delete" onclick={() => confirmDeleteLabel(addr.address)}>Yes</button>
                <button class="action-btn cancel" onclick={() => confirmDeleteAddr = ''}>No</button>
              </div>
            {:else}
              {#if addr.label}
                <span class="address-label-tag">{addr.label}</span>
              {/if}
              <button class="icon-btn" onclick={(e: MouseEvent) => { e.stopPropagation(); startEdit(addr); }} title="Edit label">
                <Pencil size={12} />
              </button>
              {#if addr.label}
                <button class="icon-btn delete" onclick={(e: MouseEvent) => { e.stopPropagation(); confirmDeleteAddr = addr.address; editingAddr = ''; }} title="Remove label">
                  <Trash2 size={12} />
                </button>
              {/if}
              <button class="copy-btn-sm" onclick={(e: MouseEvent) => { e.stopPropagation(); copyAddress(addr.address); }}
                title={copied && copiedAddr === addr.address ? 'Copied' : 'Copy'}>
                {#if copied && copiedAddr === addr.address}
                  <Check size={12} />
                {:else}
                  <Copy size={12} />
                {/if}
                <span>{copied && copiedAddr === addr.address ? 'Copied' : 'Copy'}</span>
              </button>
              <button class="icon-btn" onclick={(e: MouseEvent) => { e.stopPropagation(); goto(`/transactions?search=${encodeURIComponent(addr.address)}`); }} title="View transactions">
                <Eye size={12} />
              </button>
            {/if}
          </div>
        {/each}
      </div>
    </div>
  {/if}
</div>

<style>
  .receive-view { width: 100%; }
  .top-section { display: flex; gap: 32px; align-items: flex-start; margin-bottom: 28px; }
  .top-left { flex: 1; display: flex; flex-direction: column; gap: 12px; }
  .page-title { font-size: 24px; font-weight: 600; margin: 0; }
  .form-group { display: flex; flex-direction: column; gap: 6px; }
  .form-label { font-size: 13px; font-weight: 600; color: var(--text-secondary); }
  .label-input { padding: 10px 12px; border: 1px solid var(--border); border-radius: var(--radius-sm); font-size: 14px; outline: none; transition: border-color 0.15s; max-width: 300px; }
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
  .addresses-section {}
  .section-title { font-size: 16px; font-weight: 600; margin: 0 0 12px; color: var(--text-secondary); }
  .address-list { display: flex; flex-direction: column; border: 1px solid var(--border); border-radius: var(--radius); overflow: hidden; }
  .address-row {
    display: flex;
    align-items: center;
    gap: 12px;
    padding: 10px 12px;
    border-bottom: 1px solid var(--border);
    transition: background 0.1s;
    cursor: pointer;
  }
  .address-row:last-child { border-bottom: none; }
  .address-row:hover { background: var(--bg-secondary); }
  .address-row.selected { background: var(--accent-light); border-left: 3px solid var(--accent); }
  .address-text-sm { font-size: 12px; flex: 1; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; color: var(--text-secondary); }
  .address-label-tag { font-size: 11px; background: var(--bg-active); padding: 2px 8px; border-radius: var(--radius-sm); }
  .qr-section { flex-shrink: 0; }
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
  .icon-btn {
    display: flex;
    align-items: center;
    justify-content: center;
    width: 28px;
    height: 28px;
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    background: var(--bg-primary);
    cursor: pointer;
    color: var(--text-secondary);
    transition: background 0.15s, color 0.15s, border-color 0.15s;
    flex-shrink: 0;
  }
  .icon-btn:hover { background: var(--accent-light); color: var(--accent); border-color: var(--accent); }
  .icon-btn.delete:hover { background: #fef2f2; color: #dc2626; border-color: #dc2626; }
  .edit-inline, .confirm-inline {
    display: flex;
    align-items: center;
    gap: 6px;
  }
  .edit-input {
    padding: 4px 8px;
    border: 1px solid var(--accent);
    border-radius: var(--radius-sm);
    font-size: 12px;
    outline: none;
    width: 140px;
    box-shadow: 0 0 0 2px var(--accent-light);
  }
  .confirm-text { font-size: 12px; color: #dc2626; font-weight: 500; white-space: nowrap; }
  .action-btn {
    padding: 3px 10px;
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    font-size: 11px;
    font-weight: 500;
    cursor: pointer;
    transition: background 0.15s, color 0.15s;
    white-space: nowrap;
  }
  .action-btn.save { background: var(--accent); color: white; border-color: var(--accent); }
  .action-btn.save:hover { background: var(--accent-hover); }
  .action-btn.cancel { background: var(--bg-primary); color: var(--text-secondary); }
  .action-btn.cancel:hover { background: var(--bg-secondary); }
  .action-btn.delete { background: #dc2626; color: white; border-color: #dc2626; }
  .action-btn.delete:hover { background: #b91c1c; }
</style>
