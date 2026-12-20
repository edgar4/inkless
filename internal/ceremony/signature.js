(() => {
  const handoff = document.getElementById('handoff');
  if (handoff) {
    const parts = /^#([A-Za-z0-9_-]{43})\.([a-f0-9]{64})$/.exec(location.hash);
    history.replaceState(null, '', location.pathname);
    if (!parts) {
      handoff.querySelector('p').textContent = 'Open the document again from your account.';
      return;
    }
    handoff.elements.token.value = parts[1];
    handoff.elements.nonce.value = parts[2];
    handoff.submit();
    return;
  }
  const back = document.querySelector('a.continue');
  if (back) {
    location.replace(back.href);
    return;
  }
  const pad = document.querySelector('#signature');
  const pen = pad.getContext('2d');
  if (!pen || !window.PointerEvent) return;
  const panel = pad.closest('details');
  const input = panel.querySelector('input');
  const clear = panel.querySelector('button');
  const warning = panel.querySelector('[role=alert]');
  panel.hidden = false;
  pen.lineWidth = 3;
  pen.lineCap = 'round';
  pen.strokeStyle = '#152c50';
  let strokes = [], count = 0, pointer = null;

  function reset() {
    pen.clearRect(0, 0, pad.width, pad.height);
    strokes = [];
    count = 0;
    pointer = null;
    input.value = '';
    warning.hidden = true;
  }
  clear.addEventListener('click', reset);
  window.addEventListener('pageshow', event => {
    if (event.persisted) reset();
  });
  function draw(event) {
    if (pointer !== event.pointerId || !warning.hidden) return;
    const rect = pad.getBoundingClientRect();
    const x = Math.round((event.clientX - rect.left) * pad.width / rect.width);
    const y = Math.round((event.clientY - rect.top) * pad.height / rect.height);
    if (x < 0 || y < 0 || x > pad.width || y > pad.height) {
      pointer = null;
      return;
    }
    const stroke = strokes[strokes.length - 1];
    const last = stroke[stroke.length - 1];
    if (last && last[0] === x && last[1] === y) return;
    if (count >= 1024) {
      warning.hidden = false;
      return;
    }
    pen.beginPath();
    pen.moveTo(...(last || [x, y]));
    pen.lineTo(x, y);
    pen.stroke();
    stroke.push([x, y]);
    count++;
  }
  pad.addEventListener('pointerdown', event => {
    if (!event.isPrimary || pointer !== null || event.button !== 0 || !warning.hidden) return;
    pad.setPointerCapture(event.pointerId);
    pointer = event.pointerId;
    strokes.push([]);
    draw(event);
    if (!strokes[strokes.length - 1].length) strokes.pop();
  });
  pad.addEventListener('pointermove', draw);
  pad.addEventListener('lostpointercapture', event => {
    if (pointer === event.pointerId) pointer = null;
  });
  input.form.addEventListener('submit', event => {
    if (!warning.hidden || ((count || panel.hasAttribute("data-required")) && !strokes.some(s => s.length > 1))) {
      event.preventDefault();
      panel.open = true;
      warning.hidden = false;
      return;
    }
    input.value = count ? JSON.stringify(strokes) : '';
  });
})();
