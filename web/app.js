import { encryptSecret, decryptSecret, decodeKey, MAX_BYTES } from './crypto.mjs';
const $ = id => document.getElementById(id);
const form = $('create-form');
const message = $('message');
const feedback = $('feedback');
const match = /^\/s\/([a-f0-9]{64})$/.exec(location.pathname);
let packagePath, commandMode = match ? 'receive' : 'send', currentLink = match ? location.href : '';
function notify(text, error = false) {
  feedback.textContent = text;
  feedback.classList.toggle('error', error);
  feedback.hidden = !text;
}
function selectPanel(id) {
  for (const panel of ['create-form', 'created-panel', 'reveal-panel']) $(panel).hidden = id !== panel;
}
function localDate(date) {
  const pad = n => String(n).padStart(2, '0');
  return `${date.getFullYear()}-${pad(date.getMonth()+1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}`;
}
function updateDates() {
  $('expiry-date').min = localDate(new Date(Date.now() + 60000));
  $('expiry-date').max = localDate(new Date(Date.now() + 7 * 86400000 - 60000));
}
updateDates();
$('expiry-date').value = localDate(new Date(Date.now() + 86400000));
$('expiry').addEventListener('change', () => {
  $('custom-expiry').hidden = $('expiry').value !== 'custom';
  $('expiry-date').required = $('expiry').value === 'custom';
  updateDates(); updateCommand();
});
$('views').addEventListener('change', updateCommand);
message.addEventListener('input', () => {
  const size = new TextEncoder().encode(message.value).length;
  $('size-note').hidden = size < MAX_BYTES * 0.9;
  $('size-note').textContent = `${(size/1024).toFixed(1)} / 32 KiB`;
  message.setCustomValidity(size > MAX_BYTES ? 'The secret must be no larger than 32 KiB.' : '');
});
async function copy(text, button) {
  try {
    await navigator.clipboard.writeText(text);
    const original = button.innerHTML;
    button.textContent = 'Copied!';
    setTimeout(() => { button.innerHTML = original; }, 1800);
  } catch { notify('Clipboard unavailable. Select and copy the text manually.', true); }
}
async function responseJson(response) {
  const data = await response.json();
  if (!response.ok) throw new Error(data.error || 'Request failed. Please try again.');
  return data;
}
const quote = value => `'${value.replaceAll("'", "'\\''")}'`;
function updateCommand() {
  $('tab-send').setAttribute('aria-pressed', String(commandMode === 'send'));
  $('tab-receive').setAttribute('aria-pressed', String(commandMode === 'receive'));
  if (!packagePath) return;
  const prefix = `npx --yes --package=${quote(location.origin + packagePath)} happysecret`;
  if (commandMode === 'send') {
    const expiry = ({ 3600: '1h', 86400: '1d', 259200: '3d', 604740: '7d' })[$('expiry').value] || '1d';
    $('command').textContent = `${prefix} create \\\n  --server ${quote(location.origin)} --expires ${expiry} --views ${$('views').value} < secret.txt`;
    $('command-hint').textContent = $('expiry').value === 'custom' ? 'Reads secret.txt. Example expires in 1 day.' : 'Reads secret.txt. Encrypts locally.';
  } else {
    $('command').textContent = `${prefix} get \\\n  ${quote(currentLink || `${location.origin}/s/<id>#<key>`)}`;
    $('command-hint').textContent = 'Uses one reveal. Prints the secret.';
  }
}
$('tab-send').addEventListener('click', () => { commandMode = 'send'; updateCommand(); });
$('tab-receive').addEventListener('click', () => { commandMode = 'receive'; updateCommand(); });
$('copy-command').disabled = true;
fetch('/client.json', { cache: 'no-store' }).then(responseJson).then(config => {
  packagePath = config.packagePath; updateCommand(); $('copy-command').disabled = false;
}).catch(() => { $('command').textContent = 'Command unavailable. Reload to try again.'; });
$('copy-command').addEventListener('click', () => copy($('command').textContent, $('copy-command')));
form.addEventListener('submit', async event => {
  event.preventDefault();
  const button = $('create-button'), label = $('create-label');
  button.disabled = true; label.textContent = 'Encrypting…'; notify('');
  try {
    const expires = $('expiry').value === 'custom' ? new Date($('expiry-date').value).getTime() : Date.now() + Number($('expiry').value) * 1000;
    if (!Number.isFinite(expires) || expires < Date.now() + 5000 || expires > Date.now() + 7 * 86400000) throw new Error('Choose a future expiration within 7 days.');
    const expiresAt = new Date(expires).toISOString(), maxViews = Number($('views').value);
    const { id, key, envelope } = await encryptSecret(message.value, { expiresAt, maxViews });
    label.textContent = 'Creating link…';
    await responseJson(await fetch(`/api/v1/secrets/${id}`, { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(envelope), cache: 'no-store', referrerPolicy: 'no-referrer', signal: AbortSignal.timeout(20000), redirect: 'error' }));
    currentLink = `${location.origin}/s/${id}#${key}`;
    $('share-link').value = currentLink;
    $('created-details').textContent = `${maxViews === 1 ? 'One reveal' : `${maxViews} reveals`} · Expires ${new Date(expiresAt).toLocaleString()}`;
    message.value = ''; message.dispatchEvent(new Event('input'));
    selectPanel('created-panel'); commandMode = 'receive'; updateCommand(); $('copy-link').focus();
  } catch (error) { notify(error.message || 'Unable to create this secret.', true); }
  finally { button.disabled = false; label.textContent = 'Create link'; }
});
$('copy-link').addEventListener('click', () => copy($('share-link').value, $('copy-link')));
$('share-link').addEventListener('click', () => $('share-link').select());
$('copy-secret').addEventListener('click', () => copy($('revealed-message').value, $('copy-secret')));
$('another').addEventListener('click', () => {
  $('share-link').value = ''; currentLink = ''; selectPanel('create-form'); commandMode = 'send'; updateCommand(); notify(''); message.focus();
});
if (match) {
  selectPanel('reveal-panel'); document.title = 'A secret for you — HappySecret';
  const id = match[1]; let encodedKey = location.hash.slice(1);
  try { decodeKey(encodedKey); }
  catch {
    $('reveal-button').hidden = true; $('reveal-title').textContent = 'This link is incomplete.';
    $('reveal-description').textContent = 'Ask for the complete link, including the part after #. No view has been used.';
  }
  $('reveal-button').addEventListener('click', async () => {
    const button = $('reveal-button'); button.disabled = true; button.textContent = 'Revealing…'; notify('');
    try {
      const response = await fetch(`/api/v1/secrets/${id}/consume`, { method: 'POST', cache: 'no-store', referrerPolicy: 'no-referrer', signal: AbortSignal.timeout(20000), redirect: 'error' });
      if (response.status === 410) {
        button.hidden = true; $('reveal-title').textContent = 'Secret unavailable.';
        $('reveal-description').textContent = 'Expired or already revealed. Ask for a new link.';
        clearLink(); return;
      }
      const envelope = await responseJson(response);
      // Once ciphertext is released, this view is spent, even if decryption fails.
      button.hidden = true;
      let plaintext;
      try { plaintext = await decryptSecret(id, encodedKey, envelope); }
      catch { clearLink(); throw new Error('Decryption failed. This view was used. Check the link with the sender.'); }
      $('revealed-message').value = plaintext; $('revealed-content').hidden = false;
      $('reveal-title').textContent = 'Secret revealed.'; $('reveal-description').textContent = 'Save it before leaving.';
      $('remaining-details').textContent = envelope.remainingViews === 0 ? 'Last reveal. Encrypted content removed.' : `${envelope.remainingViews} reveals left · Expires ${new Date(envelope.expiresAt).toLocaleString()}`;
      if (envelope.remainingViews === 0) { $('destroy-secret').disabled = true; $('destroy-secret').textContent = 'Secret already destroyed'; }
      clearLink(); $('copy-secret').focus();
    } catch (error) {
      notify(error.name === 'TimeoutError' || error.message === 'Failed to fetch' ? 'Connection interrupted. A view may have been used. Retrying can use another.' : error.message, true);
      button.disabled = false; button.textContent = 'Try to reveal again';
    }
  });
  $('destroy-secret').addEventListener('click', async () => {
    const button = $('destroy-secret'); button.disabled = true; button.textContent = 'Destroying…'; notify('');
    try {
      const response = await fetch(`/api/v1/secrets/${id}`, { method: 'DELETE', cache: 'no-store', referrerPolicy: 'no-referrer', signal: AbortSignal.timeout(20000), redirect: 'error' });
      if (!response.ok) await responseJson(response);
      button.textContent = 'Secret destroyed';
      $('remaining-details').textContent = 'Encrypted content removed from the server.';
    } catch (error) {
      button.disabled = false; button.textContent = 'Destroy secret';
      notify('Could not confirm destruction. Please try again.', true);
    }
  });
  function clearLink() { encodedKey = ''; currentLink = ''; history.replaceState(null, '', location.pathname); updateCommand(); }
}
window.addEventListener('pagehide', () => {
  message.value = ''; $('revealed-message').value = ''; $('share-link').value = ''; currentLink = ''; $('command').textContent = '';
});
window.addEventListener('pageshow', event => { if (event.persisted) location.reload(); });
