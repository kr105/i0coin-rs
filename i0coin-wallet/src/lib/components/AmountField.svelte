<script lang="ts">
  let { value = $bindable(0), unit = $bindable<'I0C' | 'sat'>('I0C') }: {
    value: number;
    unit: 'I0C' | 'sat';
  } = $props();

  let displayValue = $state('');
  const SATOSHIS_PER_COIN = 100_000_000;

  function onInput(e: Event) {
    const input = e.target as HTMLInputElement;
    displayValue = input.value;
    const parsed = parseFloat(displayValue);
    if (isNaN(parsed) || parsed < 0) { value = 0; return; }
    value = unit === 'I0C' ? Math.round(parsed * SATOSHIS_PER_COIN) : Math.round(parsed);
  }

  function toggleUnit() {
    if (unit === 'I0C') {
      unit = 'sat';
      displayValue = value > 0 ? value.toString() : '';
    } else {
      unit = 'I0C';
      displayValue = value > 0 ? (value / SATOSHIS_PER_COIN).toFixed(8).replace(/0+$/, '').replace(/\.$/, '') : '';
    }
  }
</script>

<div class="amount-wrapper">
  <input type="text" inputmode="decimal" class="amount-input"
    placeholder={unit === 'I0C' ? '0.00' : '0'} value={displayValue} oninput={onInput} />
  <button class="unit-toggle" onclick={toggleUnit}>{unit}</button>
</div>

<style>
  .amount-wrapper { display: flex; gap: 0; }
  .amount-input { flex: 1; padding: 10px 12px; border: 1px solid var(--border); border-radius: 6px 0 0 6px; font-family: var(--font-mono); font-size: 14px; outline: none; }
  .amount-input:focus { border-color: var(--accent); }
  .unit-toggle { padding: 10px 16px; border: 1px solid var(--border); border-left: none; border-radius: 0 6px 6px 0; background: var(--bg-secondary); cursor: pointer; font-size: 13px; font-weight: 600; min-width: 50px; }
  .unit-toggle:hover { background: var(--bg-hover); }
</style>
