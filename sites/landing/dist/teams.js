// Sharing one sandbox, and the three levels of limits.
import { put } from './language.js';
import { print } from './use.js';

export function startShare(root) {
  const result = root.querySelector('[data-result]'), screen = root.querySelector('[data-console]'), revoke = root.querySelector('[data-act="revoke"]');
  const choices = [...root.querySelectorAll('[name="permission"]')];
  const mark = (level) => { for (const cell of root.querySelectorAll('[data-col]')) cell.classList.toggle('on', cell.dataset.col === level); };
  for (const choice of choices) choice.addEventListener('change', () => {
    const level = choice.value;
    mark(level);
    print(screen, 'hbx share set research --member bob --permission ' + level);
    put(result, 'teamR' + level);
    revoke.hidden = false;
    root.dataset.state = level;
  });
  revoke.addEventListener('click', () => {
    choices.forEach((choice) => { choice.checked = false; });
    mark('');
    print(screen, 'hbx share revoke research --member bob');
    put(result, 'teamRprivate');
    choices[0].focus({ preventScroll: true });
    revoke.hidden = true;
    root.dataset.state = 'private';
  });
}

export function startQuota(root) {
  const input = root.querySelector('[data-act="vcpu"]'), out = root.querySelector('[data-out]'), result = root.querySelector('[data-result]');
  const levels = [...root.querySelectorAll('[data-level]')].map((el) => ({ el, name: el.dataset.level, used: Number(el.dataset.used), limit: Number(el.dataset.limit) }));
  function show() {
    const ask = Number(input.value);
    let stopped = '';
    for (const { el, name, used, limit } of levels) {
      const over = used + ask > limit;
      el.classList.toggle('over', over);
      if (over && !stopped) stopped = name;
      el.querySelector('.used').style.width = (used / limit) * 100 + '%';
      el.querySelector('.ask').style.width = (Math.min(ask, limit - used) / limit) * 100 + '%';
      el.querySelector('.count').textContent = used + ' + ' + ask + ' / ' + limit;
    }
    out.textContent = ask;
    put(result, stopped ? 'quotaR' + stopped : 'quotaROk', { ask });
    root.dataset.state = stopped ? 'refused' : 'allowed';
  }
  input.addEventListener('input', show);
  show();
}
