<script lang="ts">
  import { validateAddress } from '$lib/utils/tauri';

  let { value = $bindable(''), valid = $bindable<boolean | null>(null) }: {
    value: string;
    valid: boolean | null;
  } = $props();

  let isMine = $state(false);
  let debounceTimer: ReturnType<typeof setTimeout>;

  function onInput(e: Event) {
    const input = e.target as HTMLInputElement;
    value = input.value;
    clearTimeout(debounceTimer);
    if (value.length < 5) { valid = null; return; }
    debounceTimer = setTimeout(async () => {
      const result = await validateAddress(value);
      valid = result.valid;
      isMine = result.is_mine;
    }, 300);
  }

  async function handlePaste() {
    const text = await navigator.clipboard.readText();
    value = text.trim();
    const result = await validateAddress(value);
    valid = result.valid;
    isMine = result.is_mine;
  }
</script>

<div class="address-input-wrapper">
  <div class="input-row">
    <input type="text" class="address-input" class:valid={valid === true} class:invalid={valid === false}
      placeholder="i0c1q..." {value} oninput={onInput} spellcheck="false" />
    <button class="paste-btn" onclick={handlePaste}>Paste</button>
  </div>
  {#if valid === false}
    <span class="validation-msg error">Invalid address</span>
  {:else if isMine}
    <span class="validation-msg info">This is your own address</span>
  {/if}
</div>

<style>
  .address-input-wrapper { display: flex; flex-direction: column; gap: 4px; }
  .input-row { display: flex; gap: 8px; }
  .address-input { flex: 1; padding: 10px 12px; border: 1px solid var(--border); border-radius: 6px; font-family: var(--font-mono); font-size: 14px; outline: none; transition: border-color 0.15s; }
  .address-input:focus { border-color: var(--accent); }
  .address-input.valid { border-color: var(--success); }
  .address-input.invalid { border-color: var(--danger); }
  .paste-btn { padding: 10px 16px; border: 1px solid var(--border); border-radius: 6px; background: var(--bg-secondary); cursor: pointer; font-size: 13px; font-weight: 500; }
  .paste-btn:hover { background: var(--bg-hover); }
  .validation-msg { font-size: 12px; }
  .validation-msg.error { color: var(--danger); }
  .validation-msg.info { color: var(--text-muted); }
</style>
