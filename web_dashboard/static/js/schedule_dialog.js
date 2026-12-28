// A picker for a POV's run schedule: time inputs, a timezone list and day checkboxes, in
// place of four window.prompt() boxes that wanted "HH:MM", an IANA name and "1111100".
//
// Shared by the POV list and the POV detail page, which both used to carry their own prompt
// chain. Plain DOM and inline styles on purpose: it is injected on demand, so it needs no
// template markup, and tailwind.css is a committed build that a new class would miss.
//
//   const r = await window.openScheduleDialog({cur: env.schedule, startOnly: true});
//   // r === null (cancelled) or {suspend, resume, tz, days} in the API's own strings;
//   // all four blank means "remove the schedule".
(function () {
  const DAY_LABELS = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'];

  function zones() {
    let list = [];
    try { list = Intl.supportedValuesOf('timeZone'); } catch (e) { /* older browser */ }
    if (!list.length) {
      list = ['America/New_York', 'America/Chicago', 'America/Denver', 'America/Los_Angeles',
              'Europe/London', 'Europe/Paris', 'Europe/Berlin', 'Asia/Kolkata', 'Asia/Tokyo',
              'Australia/Sydney'];
    }
    return list.indexOf('UTC') === -1 ? ['UTC'].concat(list) : list;
  }

  function el(tag, props, children) {
    const n = document.createElement(tag);
    Object.assign(n, props || {});
    (children || []).forEach(c => n.appendChild(typeof c === 'string' ? document.createTextNode(c) : c));
    return n;
  }

  window.openScheduleDialog = function (opts) {
    opts = opts || {};
    const cur = opts.cur || {};
    const startOnly = !!opts.startOnly;
    let browserTz = 'UTC';
    try { browserTz = Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC'; } catch (e) { /* keep UTC */ }
    const tzNow = cur.schedule_timezone || browserTz;
    const days = (cur.schedule_days || '1111100').split('');

    return new Promise(function (resolve) {
      const dlg = el('dialog');
      dlg.style.cssText = 'border:1px solid #d1d5db;border-radius:8px;padding:20px;max-width:380px;width:92vw;font-size:14px';
      const field = 'width:100%;border:1px solid #d1d5db;border-radius:4px;padding:6px 8px;margin-top:4px';
      const label = 'display:block;margin-top:12px;font-weight:600;color:#374151';

      const suspend = el('input', {type: 'time', value: cur.suspend_at_local || ''});
      suspend.style.cssText = field;
      const resume = el('input', {type: 'time', value: cur.resume_at_local || (startOnly ? '08:00' : '')});
      resume.style.cssText = field;
      const tz = el('select');
      tz.style.cssText = field;
      zones().forEach(function (z) {
        const o = el('option', {value: z, textContent: z});
        if (z === tzNow) o.selected = true;
        tz.appendChild(o);
      });
      const dayBoxes = DAY_LABELS.map(function (d, i) {
        const cb = el('input', {type: 'checkbox', checked: days[i] === '1'});
        const l = el('label', {}, [cb, ' ' + d]);
        l.style.cssText = 'margin-right:10px;white-space:nowrap';
        return {cb: cb, node: l};
      });
      const err = el('p');
      err.style.cssText = 'color:#b91c1c;margin-top:10px;min-height:1em';

      const kids = [el('h3', {textContent: startOnly ? 'Scheduled start' : 'Run schedule'})];
      kids[0].style.cssText = 'font-size:16px;font-weight:700';
      if (!startOnly) {
        const l = el('label', {textContent: 'Suspend at (empty = never)'}); l.style.cssText = label;
        kids.push(l, suspend);
      }
      const rl = el('label', {textContent: startOnly ? 'Start at' : 'Resume at (empty = stays down until started)'});
      rl.style.cssText = label;
      const tl = el('label', {textContent: 'Timezone'}); tl.style.cssText = label;
      const dl = el('div', {textContent: 'Days'}); dl.style.cssText = label;
      const dayRow = el('div', {}, dayBoxes.map(b => b.node)); dayRow.style.marginTop = '6px';
      kids.push(rl, resume, tl, tz, dl, dayRow, err);

      const btn = 'padding:6px 12px;border-radius:4px;border:1px solid #d1d5db;background:#fff;cursor:pointer';
      const save = el('button', {type: 'button', textContent: 'Save'});
      save.style.cssText = btn + ';background:#2563eb;color:#fff;border-color:#2563eb';
      const cancel = el('button', {type: 'button', textContent: 'Cancel'}); cancel.style.cssText = btn;
      const remove = el('button', {type: 'button', textContent: 'Remove schedule'});
      remove.style.cssText = btn + ';color:#b91c1c;margin-right:auto';
      const row = el('div', {}, [remove, cancel, save]);
      row.style.cssText = 'display:flex;gap:8px;margin-top:14px';
      kids.push(row);
      kids.forEach(k => dlg.appendChild(k));
      document.body.appendChild(dlg);

      let done = false;
      function finish(v) {
        if (done) return;
        done = true;
        if (dlg.open) dlg.close();
        dlg.remove();
        resolve(v);
      }
      cancel.onclick = function () { finish(null); };
      dlg.addEventListener('cancel', function () { finish(null); });   // Esc
      remove.onclick = function () { finish({suspend: '', resume: '', tz: '', days: ''}); };
      save.onclick = function () {
        const s = startOnly ? '' : suspend.value;
        const r = resume.value;
        if (!s && !r) { err.textContent = 'Pick a time, or use Remove schedule.'; return; }
        if (s && r && s === r) { err.textContent = 'Suspend and resume cannot be the same time.'; return; }
        const d = dayBoxes.map(b => b.cb.checked ? '1' : '0').join('');
        if (d.indexOf('1') === -1) { err.textContent = 'Select at least one day.'; return; }
        finish({suspend: s, resume: r, tz: tz.value, days: d});
      };
      dlg.showModal();
    });
  };
})();
