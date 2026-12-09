// テストだけで読み込む content script（ADR 0014 の未決 1 の確かめ）。拡張の保存場所を content script
// から読めるか、変更の知らせ（onChanged）が届くかを記録し、ページの DOM に書く。
(() => {
  const out = { local: null, session: null, localError: null, sessionError: null, changes: [], listenerError: null };
  const publish = () => {
    document.documentElement.dataset.serkProbe = JSON.stringify(out);
  };
  try {
    chrome.storage.onChanged.addListener((changes, area) => {
      out.changes.push({ area, keys: Object.keys(changes), values: JSON.stringify(changes) });
      publish();
    });
  } catch (e) {
    out.listenerError = String(e);
  }
  chrome.storage.local.get(null).then(
    (v) => {
      out.local = v;
      publish();
    },
    (e) => {
      out.localError = String(e);
      publish();
    },
  );
  chrome.storage.session.get(null).then(
    (v) => {
      out.session = v;
      publish();
    },
    (e) => {
      out.sessionError = String(e);
      publish();
    },
  );
  publish();
})();
