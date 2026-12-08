// XMLVault — interface web unique (gestion des commits et des versions).
// Aucune dépendance. Le DOM est construit nœud par nœud (textContent) :
// aucune donnée n'est jamais interprétée comme du HTML.
'use strict';

const API = '/api/v1';
let me = null;   // compte connecté (GET /auth/me)
let csrf = null; // jeton CSRF de la session

// ---------------------------------------------------------------- utilitaires

function el(tag, attrs, ...children) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k.startsWith('on')) n.addEventListener(k.slice(2), v);
    else if (k === 'class') n.className = v;
    else if (v === true) n.setAttribute(k, '');
    else n.setAttribute(k, String(v));
  }
  for (const c of children.flat()) {
    if (c === undefined || c === null || c === false) continue;
    n.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return n;
}

const $ = (id) => document.getElementById(id);
const short = (h) => (h || '').slice(0, 8);
const when = (t) => (t ? new Date(t).toLocaleString('fr-FR') : '—');

function flash(msg, kind) {
  const d = el('div', { class: kind || '' }, msg);
  $('flash').append(d);
  setTimeout(() => d.remove(), kind === 'bad' ? 8000 : 4000);
}

class ApiError extends Error {
  constructor(status, code, message) { super(message || code || ('HTTP ' + status)); this.status = status; this.code = code; }
}

async function call(method, path, body) {
  const opt = { method, headers: {}, credentials: 'same-origin' };
  if (body !== undefined) { opt.headers['Content-Type'] = 'application/json'; opt.body = JSON.stringify(body); }
  if (method !== 'GET' && csrf) opt.headers['X-CSRF-Token'] = csrf;
  return fetch(API + path, opt);
}

async function refresh() {
  const r = await fetch(API + '/auth/refresh', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}', credentials: 'same-origin' });
  if (!r.ok) return false;
  me = await r.json(); csrf = me.csrf;
  return true;
}

async function api(method, path, body) {
  let r = await call(method, path, body);
  if (r.status === 401 && !path.startsWith('/auth/') && await refresh()) r = await call(method, path, body);
  if (r.status === 204 || r.status === 202) return null;
  const data = await r.json().catch(() => null);
  if (!r.ok) {
    if (r.status === 401 && !path.startsWith('/auth/login')) { me = null; csrf = null; showLogin(); }
    throw new ApiError(r.status, data && data.error, data && data.message);
  }
  return data;
}

// run exécute une action et affiche l'erreur éventuelle.
async function run(fn, okMsg) {
  try {
    const v = await fn();
    if (okMsg) flash(okMsg, 'ok');
    return v;
  } catch (e) {
    flash(e.message, 'bad');
    return undefined;
  }
}

// ask ouvre une boîte de saisie ; résout avec les valeurs, ou null.
function ask(title, fields, confirmLabel) {
  return new Promise((resolve) => {
    const inputs = {};
    const form = el('form', { method: 'dialog' },
      el('h2', {}, title),
      fields.map((f) => {
        const inp = f.options
          ? el('select', { name: f.name }, f.options.map(([v, l]) => el('option', { value: v, selected: v === f.value }, l)))
          : el('input', { name: f.name, type: f.type || 'text', value: f.value || '', required: f.required, autocomplete: f.autocomplete || 'off' });
        inputs[f.name] = inp;
        return [el('label', {}, f.label), inp];
      }),
      el('div', { class: 'row' },
        el('button', { type: 'submit', class: 'primary', value: 'ok' }, confirmLabel || 'Valider'),
        el('button', { type: 'button', onclick: () => { dlg.close(); } }, 'Annuler')));
    const dlg = el('dialog', {}, form);
    dlg.addEventListener('close', () => {
      const ok = dlg.returnValue === 'ok';
      const vals = {};
      for (const [k, i] of Object.entries(inputs)) vals[k] = i.value;
      dlg.remove();
      resolve(ok ? vals : null);
    });
    document.body.append(dlg);
    dlg.showModal();
  });
}

function badge(text, kind) { return el('span', { class: 'badge ' + (kind || '') }, text); }

const kindLabel = { added: 'ajout', removed: 'suppression', modified: 'modification', moved: 'déplacement' };

function describeNode(n) {
  if (!n) return '';
  const attrs = (n.attrs || []).map((a) => a.name + '="' + a.value + '"').join(' ');
  return '<' + n.name + (attrs ? ' ' + attrs : '') + '>' + (n.text ? ' ' + n.text : '') + (n.retained ? ' [conservé]' : '');
}

function changesTable(cs) {
  if (!cs || cs.length === 0) return el('p', { class: 'muted' }, 'Aucun changement.');
  return el('table', {},
    el('thead', {}, el('tr', {}, el('th', {}, 'Changement'), el('th', {}, 'Chemin'), el('th', {}, 'Origine'), el('th', {}, 'Avant'), el('th', {}, 'Après'))),
    el('tbody', {}, cs.filter((c) => c.kind === 'modified' || c.kind === 'moved' || c.root).map((c) =>
      el('tr', { class: c.kind },
        el('td', {}, kindLabel[c.kind] || c.kind),
        el('td', { class: 'mono' }, c.path),
        el('td', {}, c.origin),
        el('td', { class: 'mono' }, describeNode(c.old)),
        el('td', { class: 'mono' }, describeNode(c.new))))));
}

function tabs(items, current, base) {
  return el('div', { class: 'tabs' }, items.map(([k, label]) =>
    el('a', { href: '#' + base + '/' + k, class: k === current ? 'on' : '' }, label)));
}

// ------------------------------------------------------------------ connexion

function showLogin() {
  $('top').hidden = true;
  const user = el('input', { id: 'u', autocomplete: 'username', required: true });
  const pass = el('input', { id: 'p', type: 'password', autocomplete: 'current-password', required: true });
  const form = el('form', { class: 'card login', onsubmit: async (ev) => {
    ev.preventDefault();
    const r = await run(() => api('POST', '/auth/login', { username: user.value, password: pass.value }));
    if (r) { me = r; csrf = r.csrf; start(); }
  } },
  el('h1', {}, 'XMLVault'),
  el('label', { for: 'u' }, 'Utilisateur'), user,
  el('label', { for: 'p' }, 'Mot de passe'), pass,
  el('div', { class: 'row' }, el('button', { type: 'submit', class: 'primary' }, 'Se connecter')));
  $('main').replaceChildren(form);
  user.focus();
}

async function logout() {
  await call('POST', '/auth/logout');
  me = null; csrf = null;
  location.hash = '';
  showLogin();
}

async function changePassword() {
  const v = await ask('Changer mon mot de passe', [
    { name: 'current', label: 'Mot de passe actuel', type: 'password', required: true, autocomplete: 'current-password' },
    { name: 'next', label: 'Nouveau mot de passe (12 caractères minimum)', type: 'password', required: true, autocomplete: 'new-password' },
  ], 'Changer');
  if (!v) return;
  const ok = await run(() => api('POST', '/auth/password', { current: v.current, new: v.next }), 'Mot de passe changé : reconnectez-vous.');
  if (ok !== undefined) { me = null; csrf = null; showLogin(); }
}

// --------------------------------------------------------------------- routage

const areaLabel = { public: 'Public', secure: 'Secure', admin: 'Administration' };

function start() {
  $('top').hidden = false;
  $('who').textContent = me.displayName + ' (' + me.role + ')';
  if (!location.hash || location.hash === '#') location.hash = '#' + me.areas[0];
  route();
}

function route() {
  if (!me) return;
  closeEditor();
  if (viewer) viewer.close();
  const [area, sub, arg] = location.hash.slice(1).split('/');
  $('nav').replaceChildren(...me.areas.map((a) => el('a', { href: '#' + a, class: a === area ? 'on' : '' }, areaLabel[a])));
  if (!me.areas.includes(area)) { location.hash = '#' + me.areas[0]; return; }
  if (area === 'admin') adminPage(sub || 'sync', arg);
  else if (sub === 'edit') editorPage(area);
  else levelPage(area, sub || 'pending');
}

window.addEventListener('hashchange', route);

// ------------------------------------------------------------ niveau (dossier)

async function levelPage(level, sub) {
  const items = [['pending', 'Modifications en attente'], ['history', 'Historique'], ['versions', 'Versions']];
  if (level === 'secure') items.push(['sync', 'Synchronisation']);
  const body = el('div', {}, el('p', { class: 'muted' }, 'Chargement…'));
  $('main').replaceChildren(el('h1', {}, 'Dossier ' + level), tabs(items, sub, level), body);
  try {
    if (sub === 'pending') await pendingView(level, body);
    else if (sub === 'history') await historyView(level, body);
    else if (sub === 'versions') await versionsView(level, body);
    else if (sub === 'sync') await secureSyncView(body);
  } catch (e) {
    body.replaceChildren(el('p', { class: 'muted' }, e.message));
  }
}

async function pendingView(level, body) {
  const p = await api('GET', '/' + level + '/pending');
  const status = { clean: badge('à jour', 'ok'), pending: badge('modifications en attente', 'warn'), rejected: badge('fichier rejeté', 'bad') }[p.status];
  const msg = el('input', { class: 'wide', placeholder: 'Message de commit', maxlength: 2000 });
  const commitBtn = el('button', { class: 'primary', disabled: p.status !== 'pending', onclick: async () => {
    if (!msg.value.trim()) { flash('Message de commit obligatoire', 'bad'); return; }
    const c = await run(() => api('POST', '/' + level + '/commits', { fileHash: p.fileHash, message: msg.value }), 'Commit créé');
    if (c) pendingView(level, body);
  } }, 'Commit');
  body.replaceChildren(
    el('div', { class: 'card' },
      el('div', { class: 'row' }, status,
        p.baseCommit ? el('span', { class: 'muted' }, 'base ', el('code', {}, short(p.baseCommit))) : null,
        p.detectedAt ? el('span', { class: 'muted' }, 'détecté ' + when(p.detectedAt)) : null,
        el('span', { class: 'spacer' }),
        me.drawioUrl ? el('a', { class: 'button primary', href: '#' + level + '/edit' }, 'Ouvrir dans draw.io') : null,
        el('button', { onclick: async () => { if (await run(() => api('POST', '/' + level + '/pending/rescan'))) pendingView(level, body); } }, 'Relire le fichier')),
      p.reason ? el('p', {}, 'Motif : ', p.reason) : null,
      p.reverted ? el('p', {}, p.reverted + ' modification(s) de nœuds publics annulée(s) et tracée(s).') : null,
      changesTable(p.changes),
      p.status === 'pending' ? el('div', { class: 'row' }, msg, commitBtn) : null));
}

// ----------------------------------------------------- éditeur draw.io intégré
//
// Le serveur draw.io (me.drawioUrl) est chargé dans un cadre, en mode
// « embed » : le diagramme ne passe que par postMessage entre cette page et
// le cadre, jamais par le serveur draw.io. Les messages sont échangés avec
// cette seule origine, et ceux d'une autre origine sont ignorés.

let editor = null; // { onMsg, onUnload } de l'éditeur ouvert

function closeEditor() {
  if (!editor) return;
  window.removeEventListener('message', editor.onMsg);
  window.removeEventListener('beforeunload', editor.onUnload);
  editor = null;
}

let viewer = null; // { close } de la visionneuse ouverte

// viewDiagram affiche un diagramme en lecture seule (chrome=0), par-dessus
// la page courante : version de l'historique, côté d'un conflit, aperçu.
function viewDiagram(title, file) {
  if (viewer) viewer.close();
  const origin = me.drawioUrl;
  const params = new URLSearchParams({ embed: '1', proto: 'json', chrome: '0', nav: '1', spin: '1', lang: 'fr' });
  const frame = el('iframe', { src: origin + '/?' + params, title: 'Visionneuse draw.io : ' + title, class: 'editor-frame', referrerpolicy: 'no-referrer' });
  const hint = el('p', { class: 'editor-hint' }, 'Rien ne s\'affiche ? Ouvrez ',
    el('a', { href: origin + '/', target: '_blank', rel: 'noopener noreferrer' }, origin),
    ' dans un nouvel onglet pour accepter son certificat, puis réessayez.');
  const onMsg = (ev) => {
    if (ev.origin !== origin || ev.source !== frame.contentWindow || typeof ev.data !== 'string') return;
    let m;
    try { m = JSON.parse(ev.data); } catch { return; }
    if (m.event === 'init') {
      hint.remove();
      frame.contentWindow.postMessage(JSON.stringify({ action: 'load', xml: file.content, title: file.name }), origin);
    }
  };
  const onKey = (ev) => { if (ev.key === 'Escape') close(); };
  const wrap = el('div', { class: 'editor', role: 'dialog', 'aria-label': title },
    el('div', { class: 'editor-bar' },
      el('strong', {}, title), el('code', {}, file.name), badge('lecture seule'),
      el('span', { class: 'spacer' }),
      el('button', { onclick: () => close() }, 'Fermer')),
    hint, frame);
  function close() {
    window.removeEventListener('message', onMsg);
    window.removeEventListener('keydown', onKey);
    wrap.remove();
    viewer = null;
  }
  window.addEventListener('message', onMsg);
  window.addEventListener('keydown', onKey);
  document.body.append(wrap);
  viewer = { close };
}

// viewVersion ouvre une version committée d'un niveau (hash ou étiquette).
async function viewVersion(level, version, title) {
  const f = await run(() => api('GET', '/' + level + '/file?version=' + encodeURIComponent(version)));
  if (f) viewDiagram(title, f);
}

async function editorPage(level) {
  if (!me.drawioUrl) { location.hash = '#' + level; return; }
  $('main').replaceChildren(el('p', { class: 'muted' }, 'Chargement…'));
  let f;
  try {
    f = await api('GET', '/' + level + '/file');
  } catch (e) {
    flash(e.message, 'bad');
    location.hash = '#' + level;
    return;
  }
  const origin = me.drawioUrl;
  const params = new URLSearchParams({ embed: '1', proto: 'json', spin: '1', saveAndExit: '0', noSaveBtn: '0', noExitBtn: '0', modified: 'unsavedChanges', lang: 'fr' });
  const frame = el('iframe', { src: origin + '/?' + params, title: 'Éditeur draw.io, dossier ' + level, class: 'editor-frame', referrerpolicy: 'no-referrer' });
  const state = el('span', { class: 'muted' }, 'chargement de l\'éditeur…');
  const hint = el('p', { class: 'editor-hint' }, 'L\'éditeur reste vide ? Ouvrez ',
    el('a', { href: origin + '/', target: '_blank', rel: 'noopener noreferrer' }, origin),
    ' dans un nouvel onglet pour accepter son certificat, puis revenez ici et rechargez la page.');
  const ed = { hash: f.hash, modified: false, saving: false };
  const post = (msg) => { if (frame.contentWindow) frame.contentWindow.postMessage(JSON.stringify(msg), origin); };
  const load = (xml) => post({ action: 'load', xml, title: f.name, autosave: 1 });

  const leave = async (modified) => {
    if ((modified || ed.modified) && !await ask('Quitter sans enregistrer les dernières modifications ?', [], 'Quitter')) return;
    ed.modified = false;
    location.hash = '#' + level + '/pending';
  };

  const save = async (xml) => {
    if (ed.saving) return;
    ed.saving = true;
    post({ action: 'spinner', show: true, messageKey: 'saving' });
    try {
      const r = await api('PUT', '/' + level + '/file', { baseHash: ed.hash, content: xml });
      ed.hash = r.file.hash;
      ed.modified = false;
      if (r.file.content !== xml) {
        load(r.file.content); // le serveur a réécrit le fichier (droits du dossier secure)
        flash(r.pending.reverted
          ? r.pending.reverted + ' modification(s) de nœuds publics annulée(s) : le diagramme affiché est celui du serveur.'
          : 'Le serveur a ajusté le fichier : le diagramme affiché est celui du serveur.', 'warn');
      }
      post({ action: 'status', message: 'Enregistré sur le serveur, reste à valider (commit)', modified: false });
      state.textContent = r.pending.status === 'rejected' ? 'fichier rejeté : ' + (r.pending.reason || '')
        : r.pending.status === 'pending' ? 'enregistré, en attente de commit' : 'enregistré, identique à la dernière version';
    } catch (e) {
      post({ action: 'status', message: 'Échec de l\'enregistrement', modified: true });
      if (e.code === 'stale') {
        const reload = await ask('Le fichier a changé sur le serveur depuis son ouverture (autre utilisateur, SFTP ou commit). '
          + 'Recharger la version du serveur ? Vos modifications non enregistrées seront perdues ; pour les garder, '
          + 'annulez et exportez-les d\'abord depuis draw.io (Fichier > Exporter).', [], 'Recharger');
        if (reload) {
          const cur = await run(() => api('GET', '/' + level + '/file'));
          if (cur) { f = cur; ed.hash = cur.hash; ed.modified = false; load(cur.content); }
        }
      } else {
        flash(e.message, 'bad');
      }
    } finally {
      post({ action: 'spinner', show: false });
      ed.saving = false;
    }
  };

  closeEditor();
  editor = {
    onMsg: (ev) => {
      if (ev.origin !== origin || ev.source !== frame.contentWindow || typeof ev.data !== 'string') return;
      let m;
      try { m = JSON.parse(ev.data); } catch { return; }
      if (m.event === 'init') { hint.remove(); load(f.content); state.textContent = 'ouvert'; }
      else if (m.event === 'autosave') ed.modified = true; // modification locale, pas encore enregistrée
      else if (m.event === 'save' && typeof m.xml === 'string') save(m.xml);
      else if (m.event === 'exit') leave(m.modified);
    },
    onUnload: (ev) => { if (ed.modified) ev.preventDefault(); },
  };
  window.addEventListener('message', editor.onMsg);
  window.addEventListener('beforeunload', editor.onUnload);
  $('main').replaceChildren(el('div', { class: 'editor' },
    el('div', { class: 'editor-bar' },
      el('strong', {}, 'Dossier ' + level), el('code', {}, f.name), state,
      el('span', { class: 'spacer' }),
      el('button', { onclick: () => leave(false) }, 'Retour aux modifications')),
    hint, frame));
}

async function historyView(level, body, skip) {
  skip = skip || 0;
  const cs = await api('GET', '/' + level + '/commits?skip=' + skip + '&limit=50');
  let from = null, to = null;
  const diffOut = el('div', {});
  const compare = el('button', { disabled: true, onclick: async () => {
    const d = await run(() => api('GET', '/' + level + '/diff?from=' + encodeURIComponent(from) + '&to=' + encodeURIComponent(to)));
    if (d) diffOut.replaceChildren(el('div', { class: 'card' }, el('h2', {}, 'Diff ' + short(from) + ' → ' + short(to)), changesTable(d)));
  } }, 'Comparer');
  const pick = () => { compare.disabled = !(from && to && from !== to); };
  const rows = cs.map((c) => el('tr', {},
    el('td', {}, el('input', { type: 'radio', name: 'from', title: 'de', onchange: () => { from = c.hash; pick(); } })),
    el('td', {}, el('input', { type: 'radio', name: 'to', title: 'à', onchange: () => { to = c.hash; pick(); } })),
    el('td', { class: 'mono' }, short(c.hash), c.parents.length > 1 ? ' ' : null, c.parents.length > 1 ? badge('fusion') : null),
    el('td', {}, c.author.name),
    el('td', {}, when(c.time)),
    el('td', {}, c.message),
    el('td', {},
      me.drawioUrl ? el('button', { class: 'link', onclick: () => viewVersion(level, c.hash, level + ' @ ' + short(c.hash) + ' (' + when(c.time) + ')') }, 'Voir') : null,
      el('button', { class: 'link', onclick: () => restore(level, c.hash, short(c.hash)) }, 'Restaurer'),
      el('button', { class: 'link', onclick: () => nameVersion(level, c.hash) }, 'Nommer'))));
  body.replaceChildren(
    el('div', { class: 'card' },
      el('table', {}, el('thead', {}, el('tr', {}, el('th', {}, 'De'), el('th', {}, 'À'), el('th', {}, 'Commit'), el('th', {}, 'Auteur'), el('th', {}, 'Date'), el('th', {}, 'Message'), el('th', {}, ''))),
        el('tbody', {}, rows)),
      el('div', { class: 'row' }, compare,
        skip > 0 ? el('button', { onclick: () => historyView(level, body, Math.max(0, skip - 50)) }, 'Plus récents') : null,
        cs.length === 50 ? el('button', { onclick: () => historyView(level, body, skip + 50) }, 'Plus anciens') : null)),
    diffOut);
}

async function nameVersion(level, hash) {
  const v = await ask('Nommer la version ' + short(hash), [
    { name: 'name', label: 'Nom (lettres, chiffres, . _ -)', required: true },
    { name: 'message', label: 'Description' },
  ], 'Créer');
  if (v) await run(() => api('POST', '/' + level + '/tags', { name: v.name, version: hash, message: v.message }), 'Version « ' + v.name + ' » créée');
}

async function restore(level, version, label) {
  const note = level === 'secure' ? ' Seuls les nœuds secure sont restaurés.' : '';
  const v = await ask('Restaurer ' + label + ' ?', [
    { name: 'message', label: 'Message (facultatif). Un nouveau commit est créé ; l\'historique n\'est pas réécrit.' + note },
    { name: 'discard', label: 'Modifications en attente', options: [['no', 'Refuser si des modifications sont en attente'], ['yes', 'Les abandonner']] },
  ], 'Restaurer');
  if (!v) return;
  const r = await run(() => api('POST', '/' + level + '/restore', { version, message: v.message, discardPending: v.discard === 'yes' }), 'Version restaurée');
  if (r && r.skipped && r.skipped.length) flash(r.skipped.length + ' nœud(s) n\'ont pas pu être rétablis.', 'bad');
}

async function versionsView(level, body) {
  const ts = await api('GET', '/' + level + '/tags');
  body.replaceChildren(el('div', { class: 'card' },
    ts.length === 0 ? el('p', { class: 'muted' }, 'Aucune version nommée. Nommez un commit depuis l\'historique.') :
      el('table', {}, el('thead', {}, el('tr', {}, el('th', {}, 'Version'), el('th', {}, 'Commit'), el('th', {}, 'Par'), el('th', {}, 'Date'), el('th', {}, 'Description'), el('th', {}, ''))),
        el('tbody', {}, ts.map((t) => el('tr', {},
          el('td', {}, el('strong', {}, t.name)), el('td', { class: 'mono' }, short(t.commit)), el('td', {}, t.tagger.name),
          el('td', {}, when(t.time)), el('td', {}, t.message),
          el('td', {},
            me.drawioUrl ? el('button', { class: 'link', onclick: () => viewVersion(level, t.name, level + ' : version « ' + t.name + ' »') }, 'Voir') : null,
            el('button', { class: 'link', onclick: () => restore(level, t.name, t.name) }, 'Restaurer'))))))));
}

async function secureSyncView(body) {
  const s = await api('GET', '/secure/sync');
  body.replaceChildren(el('div', { class: 'card' },
    el('p', {}, 'État : ', badge(s.state, s.state === 'idle' ? 'ok' : 'bad')),
    el('p', {}, 'Dernière vérification : ', when(s.lastCheck)),
    el('p', {}, 'Dernière fusion depuis public : ', when(s.lastMergeAt), s.lastMergeCommit ? ' (' + short(s.lastMergeCommit) + ')' : ''),
    s.conflictOpen ? el('p', {}, badge('conflit ouvert', 'bad'), ' ', s.conflictId, ' depuis ', when(s.conflictOpenedAt), ' — ',
      s.conflictPoints + ' nœud(s) en attente d\'arbitrage par un administrateur.') : el('p', { class: 'muted' }, 'Aucun conflit en cours.')));
}

// ------------------------------------------------------------- administration

async function adminPage(sub, arg) {
  const items = [['sync', 'Synchronisation'], ['conflicts', 'Conflits'], ['users', 'Comptes'], ['audit', 'Audit'], ['watchers', 'Watchers']];
  const body = el('div', {}, el('p', { class: 'muted' }, 'Chargement…'));
  $('main').replaceChildren(el('h1', {}, 'Administration'), tabs(items, sub, 'admin'), body);
  try {
    if (sub === 'sync') await adminSyncView(body);
    else if (sub === 'conflicts') await (arg ? conflictView(body, arg) : conflictsView(body));
    else if (sub === 'users') await usersView(body);
    else if (sub === 'audit') await auditView(body);
    else if (sub === 'watchers') await watchersView(body);
  } catch (e) {
    body.replaceChildren(el('p', { class: 'muted' }, e.message));
  }
}

async function adminSyncView(body) {
  const s = await api('GET', '/admin/sync');
  body.replaceChildren(el('div', { class: 'card' },
    el('div', { class: 'row' }, 'État : ', badge(s.state, s.state === 'idle' ? 'ok' : 'bad'), el('span', { class: 'spacer' }),
      el('button', { onclick: async () => { await run(() => api('POST', '/admin/sync/trigger'), 'Synchronisation demandée'); setTimeout(() => adminSyncView(body), 1000); } }, 'Synchroniser maintenant')),
    el('p', {}, 'Dernière vérification : ', when(s.lastCheck)),
    s.lastMerge ? el('p', {}, 'Dernière fusion : secure ', el('code', {}, short(s.lastMerge.commit)), ' ← public ', el('code', {}, short(s.lastMerge.publicCommit)), ' le ', when(s.lastMerge.at)) : null,
    s.lastError ? el('p', {}, badge('erreur', 'bad'), ' ', s.lastError) : null,
    s.conflict ? el('p', {}, badge('conflit ouvert', 'bad'), ' ', el('a', { href: '#admin/conflicts/' + s.conflict.id }, s.conflict.id)) : null));
}

async function conflictsView(body) {
  const cs = await api('GET', '/admin/conflicts?limit=100');
  const st = { open: badge('ouvert', 'bad'), resolved: badge('résolu', 'ok'), superseded: badge('remplacé') };
  body.replaceChildren(el('div', { class: 'card' },
    cs.length === 0 ? el('p', { class: 'muted' }, 'Aucun conflit.') :
      el('table', {}, el('thead', {}, el('tr', {}, el('th', {}, 'Conflit'), el('th', {}, 'État'), el('th', {}, 'Ouvert'), el('th', {}, 'Points'), el('th', {}, 'Résolution'))),
        el('tbody', {}, cs.map((c) => el('tr', {},
          el('td', {}, el('a', { href: '#admin/conflicts/' + c.id }, c.id)), el('td', {}, st[c.status]), el('td', {}, when(c.openedAt)),
          el('td', {}, c.items.length), el('td', {}, c.resolution ? c.resolution + (c.resolvedBy ? ' — ' + c.resolvedBy : '') : '')))))));
}

const itemLabel = {
  secure_node_orphaned: 'Nœud public supprimé alors qu\'il porte des nœuds secure',
  public_node_became_text: 'Nœud public devenu texte alors qu\'il porte des nœuds secure',
  secure_reference_broken: 'Flèche secure vers un nœud disparu',
  root_replaced: 'Racine publique remplacée',
  invalid_result: 'Résultat de fusion non conforme au schéma',
};

async function conflictView(body, id) {
  const c = await api('GET', '/admin/conflicts/' + encodeURIComponent(id));
  const out = el('div', {});
  const choices = new Map(); // nodeId → {kind, target}
  const rows = c.items.map((it) => {
    if (!it.nodeId) return el('tr', {}, el('td', {}, itemLabel[it.kind] || it.kind), el('td', {}, it.detail), el('td', {}, '—'));
    const opts = [];
    if (it.kind === 'secure_node_orphaned') opts.push(['keep', 'Conserver (nœud public marqué vault:retained)']);
    if (it.kind === 'secure_reference_broken') opts.push(['keep', 'Conserver (nœud référencé marqué vault:retained)']);
    else opts.push(['move', 'Déplacer']);
    opts.push(['accept_deletion', 'Accepter la suppression']);
    const sel = el('select', {}, opts.map(([v, l]) => el('option', { value: v }, l)));
    const target = el('input', { placeholder: 'vault:id cible (vide : plus proche ancêtre)', class: 'mono', size: 38 });
    const sync = () => { target.hidden = sel.value !== 'move'; choices.set(it.nodeId, { kind: sel.value, target }); };
    sel.addEventListener('change', sync);
    sync();
    return el('tr', {}, el('td', {}, itemLabel[it.kind] || it.kind, el('div', { class: 'mono muted' }, it.path)), el('td', {}, it.detail), el('td', {}, sel, ' ', target));
  });
  const decisions = () => [...choices.entries()].map(([nodeId, ch]) =>
    ({ nodeId, kind: ch.kind, targetId: ch.kind === 'move' ? ch.target.value.trim() : undefined }));
  const message = el('input', { class: 'wide', placeholder: 'Message de commit (facultatif)' });
  const open = c.status === 'open';
  body.replaceChildren(
    el('div', { class: 'card' },
      el('div', { class: 'row' }, el('strong', {}, c.id), badge(c.status, open ? 'bad' : 'ok'),
        el('span', { class: 'muted' }, 'secure ', el('code', {}, short(c.secureTip)), ' ← public ', el('code', {}, short(c.publicTip)), ' — ouvert ', when(c.openedAt))),
      me.drawioUrl ? el('div', { class: 'row' }, el('span', { class: 'muted' }, 'Voir dans draw.io :'),
        el('button', { onclick: () => viewVersion('secure', c.secureTip, 'Conflit ' + c.id + ' : secure actuel (' + short(c.secureTip) + ')') }, 'Secure actuel'),
        el('button', { onclick: () => viewVersion('public', c.publicTip, 'Conflit ' + c.id + ' : public, nouvelle version (' + short(c.publicTip) + ')') }, 'Public (nouveau)'),
        c.commit ? el('button', { onclick: () => viewVersion('secure', c.commit, 'Conflit ' + c.id + ' : résultat de l\'arbitrage (' + short(c.commit) + ')') }, 'Résultat') : null) : null,
      c.resolution ? el('p', {}, 'Résolution : ', c.resolution, c.resolvedBy ? ' par ' + c.resolvedBy : '', c.commit ? ' (commit ' + short(c.commit) + ')' : '') : null,
      el('table', {}, el('thead', {}, el('tr', {}, el('th', {}, 'Point'), el('th', {}, 'Détail'), el('th', {}, 'Décision'))), el('tbody', {}, rows)),
      open ? el('div', { class: 'row' },
        el('button', { onclick: async () => {
          const pv = await run(() => api('POST', '/admin/conflicts/' + encodeURIComponent(c.id) + '/preview', { decisions: decisions() }));
          if (pv) out.replaceChildren(el('div', { class: 'card' }, el('h2', {}, 'Comparaison avant / après'),
            me.drawioUrl && pv.afterFile ? el('div', { class: 'row' },
              el('button', { class: 'primary', onclick: () => viewDiagram('Conflit ' + c.id + ' : résultat si vous tranchez ainsi', { name: 'aperçu.drawio', content: pv.afterFile }) }, 'Voir le résultat dans draw.io'),
              el('button', { onclick: () => viewVersion('secure', c.secureTip, 'Conflit ' + c.id + ' : secure actuel (' + short(c.secureTip) + ')') }, 'Comparer avec secure actuel')) : null,
            el('div', { class: 'cols' }, el('div', {}, el('h2', {}, 'secure actuel'), el('pre', {}, pv.before)), el('div', {}, el('h2', {}, 'après arbitrage'), el('pre', {}, pv.after))),
            el('h2', {}, 'Changements'), changesTable(pv.changes)));
        } }, 'Aperçu'),
        message,
        el('button', { class: 'primary', onclick: async () => {
          const r = await run(() => api('POST', '/admin/conflicts/' + encodeURIComponent(c.id) + '/resolve', { decisions: decisions(), message: message.value }), 'Conflit tranché');
          if (r) conflictView(body, c.id);
        } }, 'Trancher')) : null),
    out);
}

const roleLabel = { user: 'user (public)', secure_user: 'secure_user', admin: 'admin' };
const roleOptions = Object.entries(roleLabel);

async function usersView(body) {
  const us = await api('GET', '/admin/users');
  const patch = async (u, change, msg) => { if (await run(() => api('PATCH', '/admin/users/' + u.id, change), msg)) usersView(body); };
  body.replaceChildren(el('div', { class: 'card' },
    el('div', { class: 'row' }, el('span', { class: 'spacer' }), el('button', { class: 'primary', onclick: async () => {
      const v = await ask('Nouveau compte', [
        { name: 'username', label: 'Identifiant (a-z, 0-9, . _ -)', required: true },
        { name: 'displayName', label: 'Nom affiché' },
        { name: 'email', label: 'Email (facultatif)', type: 'email' },
        { name: 'role', label: 'Rôle', options: roleOptions, value: 'user' },
        { name: 'password', label: 'Mot de passe initial (12 caractères minimum)', type: 'password', required: true, autocomplete: 'new-password' },
      ], 'Créer');
      if (v && await run(() => api('POST', '/admin/users', v), 'Compte créé')) usersView(body);
    } }, 'Nouveau compte')),
    el('table', {}, el('thead', {}, el('tr', {}, el('th', {}, 'Compte'), el('th', {}, 'Rôle'), el('th', {}, 'État'), el('th', {}, ''))),
      el('tbody', {}, us.map((u) => {
        const role = el('select', { onchange: () => patch(u, { role: role.value }, 'Rôle modifié') }, roleOptions.map(([v, l]) => el('option', { value: v, selected: v === u.role }, l)));
        const locked = u.lockedUntil && new Date(u.lockedUntil) > new Date();
        return el('tr', {},
          el('td', {}, el('strong', {}, u.username), ' ', u.displayName !== u.username ? u.displayName : '', el('div', { class: 'muted' }, u.email)),
          el('td', {}, role),
          el('td', {}, u.disabled ? badge('désactivé', 'bad') : badge('actif', 'ok'), locked ? [' ', badge('verrouillé', 'warn')] : null,
            u.failedLogins ? el('div', { class: 'muted' }, u.failedLogins + ' échec(s)') : null),
          el('td', {},
            el('button', { class: 'link', onclick: () => patch(u, { disabled: !u.disabled }, u.disabled ? 'Compte réactivé' : 'Compte désactivé') }, u.disabled ? 'Réactiver' : 'Désactiver'),
            el('button', { class: 'link', onclick: async () => {
              const v = await ask('Nouveau mot de passe pour ' + u.username, [{ name: 'password', label: '12 caractères minimum', type: 'password', required: true, autocomplete: 'new-password' }], 'Réinitialiser');
              if (v) patch(u, { password: v.password }, 'Mot de passe réinitialisé');
            } }, 'Mot de passe'),
            locked || u.failedLogins ? el('button', { class: 'link', onclick: () => patch(u, { unlock: true }, 'Compte déverrouillé') }, 'Déverrouiller') : null));
      })))));
}

async function auditView(body, filters, offset) {
  filters = filters || { actor: '', action: '', level: '' };
  offset = offset || 0;
  const qs = new URLSearchParams({ offset, limit: 100 });
  for (const [k, v] of Object.entries(filters)) if (v) qs.set(k, v);
  const evs = await api('GET', '/admin/audit?' + qs);
  const inputs = {};
  const filterRow = el('form', { class: 'row', onsubmit: (ev) => {
    ev.preventDefault();
    auditView(body, { actor: inputs.actor.value.trim(), action: inputs.action.value.trim(), level: inputs.level.value }, 0);
  } },
  inputs.actor = el('input', { placeholder: 'acteur', value: filters.actor }),
  inputs.action = el('input', { placeholder: 'action', value: filters.action }),
  inputs.level = el('select', {}, [['', 'tous niveaux'], ['auth', 'auth'], ['public', 'public'], ['secure', 'secure']].map(([v, l]) => el('option', { value: v, selected: v === filters.level }, l))),
  el('button', { type: 'submit' }, 'Filtrer'));
  body.replaceChildren(el('div', { class: 'card' }, filterRow,
    el('table', {}, el('thead', {}, el('tr', {}, el('th', {}, 'Date'), el('th', {}, 'Acteur'), el('th', {}, 'Action'), el('th', {}, 'Niveau'), el('th', {}, 'Détail'), el('th', {}, 'IP'))),
      el('tbody', {}, evs.map((e) => el('tr', {}, el('td', {}, when(e.time)), el('td', {}, e.actor), el('td', { class: 'mono' }, e.action),
        el('td', {}, e.level), el('td', {}, e.detail), el('td', { class: 'mono' }, e.ip || ''))))),
    el('div', { class: 'row' },
      offset > 0 ? el('button', { onclick: () => auditView(body, filters, Math.max(0, offset - 100)) }, 'Plus récents') : null,
      evs.length === 100 ? el('button', { onclick: () => auditView(body, filters, offset + 100) }, 'Plus anciens') : null)));
}

async function watchersView(body) {
  const ws = await api('GET', '/admin/watchers');
  body.replaceChildren(el('div', { class: 'card' },
    el('table', {}, el('thead', {}, el('tr', {}, el('th', {}, 'Dossier'), el('th', {}, 'État'), el('th', {}, 'Ingestions'), el('th', {}, 'Dernière'), el('th', {}, 'Dernière erreur'))),
      el('tbody', {}, ws.map((w) => el('tr', {}, el('td', {}, w.level), el('td', {}, w.running ? badge('actif', 'ok') : badge('arrêté', 'bad')),
        el('td', {}, w.runs), el('td', {}, when(w.lastRun)), el('td', {}, w.lastError ? w.lastError + ' (' + when(w.errorAt) + ')' : '—')))))));
}

// --------------------------------------------------------------------- démarrage

document.addEventListener('DOMContentLoaded', async () => {
  $('btn-logout').addEventListener('click', logout);
  $('btn-password').addEventListener('click', changePassword);
  const r = await call('GET', '/auth/me');
  if (r.ok) { me = await r.json(); csrf = me.csrf; start(); return; }
  if (await refresh()) { start(); return; }
  showLogin();
});
