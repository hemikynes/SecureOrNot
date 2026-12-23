(() => {
  "use strict";
  const en = document.documentElement.lang === "en";
  const tr = (tb, eb) => (en ? eb : tb);
  const by = (id) => document.getElementById(id);
  let state = null, working = false, checking = false, stopQueued = false;
  const selected = new Set();

  const EVENT_LABELS = {
    READY: tr("Hazır", "Ready"), DATA_READY: tr("Veri hazır", "Data ready"),
    ROLLED_BACK: tr("Motor geri alındı", "Engine rolled back"),
    DATA_ROLLED_BACK: tr("Veri geri alındı", "Data rolled back"),
    VERIFYING: tr("Doğrulanıyor", "Verifying"), VERIFYING_DATA: tr("Veri doğrulanıyor", "Verifying data"),
    STAGING: tr("Hazırlanıyor", "Staging"), COMPATIBILITY: tr("Uyumluluk denetimi", "Compatibility check"),
    FAILED: tr("Başarısız", "Failed")
  };
  function eventText(v) { return EVENT_LABELS[v] || v || ""; }
  function localizeError(message) {
    const raw = String(message || "");
    const map = {
      "SHA-256 mismatch": tr("SHA-256 özeti eşleşmedi", "SHA-256 digest mismatch"),
      "Invalid or incomplete offline archive": tr("Çevrimdışı arşiv geçersiz veya eksik", "Invalid or incomplete offline archive"),
      "Invalid version or verified SHA-256": tr("Sürüm veya doğrulanmış SHA-256 geçersiz", "Invalid version or verified SHA-256"),
      "Verified digest required": tr("Doğrulanmış SHA-256 özeti gerekli", "Verified digest required"),
      "Archive special file": tr("Arşivde desteklenmeyen özel dosya var", "Archive contains an unsupported special file"),
      "Archive limit exceeded": tr("Arşiv boyut/üye sınırı aşıldı", "Archive member or size limit exceeded"),
      "Unsafe archive member": tr("Arşivde güvensiz dosya yolu var", "Unsafe archive member path"),
      "Insufficient disk reserve": tr("Yetersiz boş disk alanı", "Insufficient free disk reserve"),
      "Active scan or update": tr("Etkin tarama veya güncelleme var", "Active scan or update in progress"),
      "Engine update or scan in progress": tr("Motor güncellemesi veya tarama sürüyor", "Engine update or scan in progress"),
      "Another import pending": tr("Başka bir içe aktarma sürüyor", "Another import is pending"),
      "No previous version": tr("Önceki motor sürümü yok", "No previous engine version"),
      "No previous data": tr("Önceki veri sürümü yok", "No previous data version"),
      "Native update is not supported for this engine": tr("Bu motor için yerel sürüm paketi desteklenmiyor", "Native update is not supported for this engine"),
      "No approved data update recipe": tr("Bu motor için onaylı veri güncelleme tarifi yok", "No approved data update recipe"),
      "Invalid manifest": tr("Paket manifesti geçersiz", "Invalid package manifest"),
      "Unsupported package type": tr("Desteklenmeyen paket türü", "Unsupported package type"),
      "Expected verified Linux ELF": tr("Doğrulanmış Linux ELF ikilisi bekleniyor", "Expected verified Linux ELF"),
      "Engine version mismatch": tr("Motor sürümü paketle uyuşmuyor", "Engine version mismatch")
    };
    return map[raw] ? `${map[raw]} (${tr("özgün hata", "original error")}: ${raw})` : raw;
  }
  const alertBox = (s, kind = "info") => {
    const n = by("engine-update-status");
    const cls = { error: "alert-danger", warn: "alert-warning", success: "alert-success", info: "alert-info" }[kind] || "alert-info";
    n.className = "alert " + cls + " py-2 mb-2 small";
    n.textContent = s;
  };
  async function request(url, opts = {}) {
    const r = await fetch(url, opts);
    let j = {};
    try { j = await r.json(); } catch (_) {}
    if (!r.ok) {
      const d = j.detail ?? j.error ?? r.status;
      throw Error(typeof d === "string" ? d : (d.message || JSON.stringify(d)));
    }
    return j;
  }
  const post = (url, obj) => request(url, { method: "POST", body: new URLSearchParams(obj) });
  const el = (tag, text, cls) => { const n = document.createElement(tag); n.textContent = text || ""; if (cls) n.className = cls; return n; };
  const fmtDate = (v) => { if (!v) return tr("bilinmiyor", "unknown"); const d = new Date(v); return isNaN(d) ? String(v) : d.toLocaleString(en ? "en-GB" : "tr-TR"); };

  function dataStatusText(h) {
    if (!h) return tr("Bilinmiyor", "Unknown");
    return en ? (h.status_en || h.status) : (h.status_tr || h.status);
  }
  function dataStatusClass(status) {
    return { current: "bg-green-lt text-green", stale: "bg-yellow-lt text-yellow", missing: "bg-red-lt text-red", unverifiable: "bg-azure-lt text-azure" }[status] || "bg-secondary-lt text-secondary";
  }
  function acceptanceLabel(v) {
    return ({
      missing: tr("Kurulu değil", "Not installed"),
      limited: tr("Sınırlı kapsam; tam hedef kabulü yok", "Limited scope; full target acceptance not claimed"),
      unverified_version: tr("Bu sürüm kabul edilmedi", "This version has not been accepted"),
      offline_fixtures: tr("Çevrimdışı yapılandırma ve sentetik fixture doğrulandı", "Offline configuration and synthetic fixture accepted"),
      static_verified: tr("Statik işlev doğrulandı", "Static operation accepted")
    })[v] || tr("Doğrulanmadı", "Not verified");
  }
  function installedText(x) { return x.installed === "not installed" ? tr("Kurulu değil", "Not installed") : x.installed; }
  function noteText(v) {
    if (!v) return "";
    if (v.startsWith("Official release redirect")) return tr("Sürüm biliniyor; API özeti bekleniyor", "Release known; API digest pending");
    if (v.startsWith("Prepared offline")) return tr("Hazır çevrimdışı paket gerekli", "Prepared offline package required");
    if (v.startsWith("GitHub publisher")) return tr("Yayıncı SHA-256 mevcut", "Publisher SHA-256 available");
    if (v.startsWith("Official metadata unavailable")) return tr("Resmî bilgi alınamadı", "Official metadata unavailable");
    return v;
  }
  function checkboxFor(x, selectable) {
    const c = el("input", "", "form-check-input engine-select");
    c.type = "checkbox"; c.value = x.id; c.checked = selected.has(x.id); c.disabled = working || !selectable;
    c.setAttribute("aria-label", tr("Motor seçin: ", "Select engine: ") + x.display_name);
    if (!selectable) c.title = tr("Kurulu olmadığı için güncelleme seçilemez; çevrimdışı paket ile kurulabilir.", "Cannot select for update because it is not installed; install with an offline package.");
    c.addEventListener("change", () => { if (c.checked) selected.add(x.id); else selected.delete(x.id); syncSelection(); });
    return c;
  }
  function actionButton(text, fn, disabled = false, title = "") {
    const b = el("button", text, "btn btn-sm btn-outline-primary me-1 mb-1");
    b.type = "button"; b.disabled = disabled; if (title) b.title = title; b.onclick = fn; return b;
  }
  function syncSelection() {
    const boxes = [...by("engine-admin-table").querySelectorAll("input.engine-select:not(:disabled)")];
    const checked = boxes.filter(b => b.checked);
    const all = by("select-all-engines");
    all.disabled = working || boxes.length === 0;
    all.checked = boxes.length > 0 && checked.length === boxes.length;
    all.indeterminate = checked.length > 0 && checked.length < boxes.length;
    all.title = boxes.length === 0 ? tr("Seçilebilir motor yok", "No selectable engine") : "";
    by("bulk-engines").disabled = working || selected.size === 0;
    by("clear-engines").disabled = working || selected.size === 0;
    by("engine-selection-status").textContent = tr(`${selected.size} motor seçildi`, `${selected.size} ${selected.size === 1 ? engine : engines} selected`);
    if (!working) by("engine-update-status").dataset.selection = String(selected.size);
  }
  function renderRows() {
    const tbody = by("engine-admin-table");
    tbody.replaceChildren();
    for (const x of Object.values(state.engines)) {
      const installed = x.installed !== "not installed";
      const selectable = installed;
      const row = el("tr");
      row.dataset.engine = x.id;
      const c0 = el("td", "", "col-check"); c0.append(checkboxFor(x, selectable)); row.append(c0);

      const name = el("td");
      name.append(el("div", x.display_name, "fw-semibold"));
      const sub = el("div", `${x.id} · ${x.kind}`, "text-secondary small"); name.append(sub);
      const a = el("a", tr("Resmî kaynak", "Official source"), "small");
      if (/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(x.repo)) { a.href = "https://github.com/" + x.repo; a.target = "_blank"; a.rel = "noopener noreferrer"; a.setAttribute("aria-label", tr("Resmî kaynak: ", "Official source: ") + x.id); name.append(a); }
      row.append(name);

      const type = el("td");
      type.append(el("span", x.dynamic ? tr("Dinamik", "Dynamic") : tr("Statik", "Static"), "badge bg-secondary-lt"));
      if (x.dynamic) type.append(el("div", tr("Hedef URL gerekir", "Requires target URL"), "text-secondary small"));
      row.append(type);

      const ver = el("td");
      ver.append(el("div", `${installedText(x)} / ${x.latest || "—"}`, "fw-semibold text-nowrap"));
      ver.append(el("div", tr("Referans: ", "Reference: ") + x.supported_version, "text-secondary small"));
      ver.append(el("div", acceptanceLabel(x.acceptance), "text-secondary small"));
      row.append(ver);

      const health = x.data_health || {};
      const dcell = el("td");
      const badge = el("span", dataStatusText(health), "badge " + dataStatusClass(health.status));
      badge.title = en ? (health.detail_en || "") : (health.detail_tr || "");
      dcell.append(badge);
      if (health.data_date) dcell.append(el("div", tr("Veri tarihi: ", "Data date: ") + fmtDate(health.data_date), "text-secondary small"));
      if (health.valid_until) dcell.append(el("div", tr("Geçerlilik sonu: ", "Valid until: ") + fmtDate(health.valid_until), "text-secondary small"));
      if (health.detail_tr || health.detail_en) dcell.append(el("div", en ? health.detail_en : health.detail_tr, "text-secondary small"));
      row.append(dcell);

      const st = el("td");
      let statusLine;
      if (x.update_available) statusLine = tr("Güncelleme var: ", "Update available: ") + (x.latest || "");
      else if (x.latest) statusLine = tr("Güncelleme yok (bilinen son sürüm)", "No update (latest known)");
      else if (state.check && state.check.status === "unavailable") statusLine = tr("Güncelleme kontrolü yapılamadı", "Update check could not be performed");
      else statusLine = tr("Güncelleme durumu bilinmiyor", "Update status unknown");
      st.append(el("div", statusLine, "small"));
      if (x.event && x.event.stage) st.append(el("div", `${eventText(x.event.stage)}${x.event.at ? " · " + fmtDate(x.event.at) : ""}`, "text-secondary small"));
      if (x.event && x.event.detail) st.append(el("div", noteText(x.event.detail), "text-secondary small"));
      if (x.note) st.append(el("div", noteText(x.note), "text-secondary small"));
      if (x.managed_version && x.managed_version.verified_at) st.append(el("div", tr("Son başarılı kurulum: ", "Last successful installation: ") + fmtDate(x.managed_version.verified_at), "text-secondary small"));
      if (!installed) st.append(el("div", tr("Kurulu değil: güncelleme seçilemez; çevrimdışı paket ile kurulabilir.", "Not installed: cannot be selected for update; install via offline package."), "text-warning small"));
      row.append(st);

      const actions = el("td", "", "engine-actions");
      actions.append(actionButton(tr("Güncelleyin", "Update"), () => updateMany([x.id]), working || !installed));
      actions.append(actionButton(tr("Çevrimdışı paket", "Offline package"), () => { const f = by("engine-import"); f.elements.id.value = x.id; f.elements.kind.value = x.kind === "native" ? "native" : (x.kind === "prepared" ? "prepared" : (x.kind === "data" ? "data" : "python")); f.scrollIntoView({ block: "start", behavior: "instant" }); f.elements.file.focus({ preventScroll: true }); }, working));
      actions.append(actionButton(tr("Motoru geri alın", "Rollback engine"), () => rollback(x.id, "engine"), working || !x.rollback, x.rollback ? "" : tr("Önceki motor sürümü yok", "No previous engine version")));
      if (x.data_rollback) actions.append(actionButton(tr("Veriyi geri alın", "Rollback data"), () => rollback(x.id, "data"), working));
      row.append(actions);
      tbody.append(row);
    }
    syncSelection();
  }
  async function refresh() {
    state = await request("/api/engines");
    for (const id of [...selected]) { const x = state.engines[id]; if (!x || x.installed === "not installed") selected.delete(id); }
    const homeStatusText = tr("Motor güncellemeleri: ", "Engine updates: ") + state.available;
  for (const node of [by("engine-home-status"), by("engine-admin-home-status")]) { if (node) node.textContent = homeStatusText; }
    const c = state.check || {};
    by("engine-check-time").textContent = tr("Son kontrol: ", "Last check: ") + (c.at ? `${fmtDate(c.at)} · ${c.status === "checked" ? tr("tamamlandı", "completed") : tr("yapılamadı", "unavailable")}` : tr("Henüz yok", "Never"));
    by("auto-engines").checked = !!state.auto_check;
    renderRows();
  }
  window.refreshEngineState = () => refresh().catch(e => alertBox(localizeError(e.message), "error"));

  async function check() {
    if (working || checking) return;
    checking = true; by("check-engines").disabled = true;
    try {
      await post("/api/engines/preflight", {});
      alertBox(tr("Resmî sürüm bilgisi kontrol ediliyor…", "Checking official release metadata…"), "info");
      const r = await post("/api/engines/check", {});
      await refresh();
      if (r.status === "checked") alertBox(tr("Kontrol tamamlandı. Kurulum manuel kalır.", "Check complete. Installation remains manual."), "success");
      else alertBox(tr("Güncelleme kontrolü yapılamadı: ", "Update check could not be performed: ") + (r.message || (r.check && r.check.detail) || ""), "warn");
    } catch (e) { alertBox(localizeError(e.message), "error"); }
    finally { checking = false; by("check-engines").disabled = false; }
  }

  async function updateOne(id, position, total) {
    const x = state.engines[id];
    if (!x) throw Error(tr("Motor bulunamadı", "Engine not found"));
    if (x.installed === "not installed") throw Error(tr("Motor kurulu değil; güncelleme seçilemez.", "Engine is not installed; cannot be selected for update."));
    alertBox(`${position}/${total} · ${x.display_name}: ${tr("doğrulanmış güncelleme paketi aranıyor…", "looking for a verified update package…")}`, "info");
    if (x.update_available && x.asset) {
      const token = (await post("/api/engines/begin", {})).token;
      try {
        throw Error(tr("Bu ortamda doğrulanmış motor paketi aktarım köprüsü etkin değil; çevrimdışı paket yükleyin.", "Verified engine package transfer bridge is not enabled in this environment; import an offline package."));
      } finally { await post("/api/engines/end", { token }).catch(() => {}); }
    }
    if (x.update_available) throw Error(tr("Güncelleme biliniyor ancak doğrulanmış paket kaynağı yok; çevrimdışı paket yükleyin.", "Update is known but no verified package source is available; import an offline package."));
    if (state.check && state.check.status === "unavailable") throw Error(tr("Güncelleme kontrolü yapılamadığı için güncelleme uygulanamadı; çevrimdışı paket yükleyin.", "Update could not be applied because the update check was unavailable; import an offline package."));
    throw Error(tr("Bu motor için bilinen bir güncelleme yok.", "No known update for this engine."));
  }
  async function updateMany(ids) {
    if (working || !ids.length) return;
    const names = ids.map(id => state.engines[id]?.display_name || id).join(", ");
    if (!await scannerConfirm(tr(`Seçili motorlar için güncelleme denensin mi: ${names}?`, `Attempt update for selected engines: ${names}?`))) return;
    working = true; stopQueued = false;
    by("stop-engine-queue").classList.remove("d-none"); by("stop-engine-queue").disabled = false;
    renderRows();
    const errors = []; let done = 0;
    try {
      for (const id of ids) {
        if (stopQueued) break;
        try { await updateOne(id, done + 1, ids.length); }
        catch (e) { errors.push((state.engines[id]?.display_name || id) + ": " + localizeError(e.message)); }
        finally { done++; }
      }
      const prefix = stopQueued ? tr("Kuyruk durdu. Tamamlanan işlem güvenle sonlandı. ", "Queue stopped. Completed transaction finished safely. ") : "";
      alertBox(prefix + (errors.length ? errors.join("; ") : tr("Güncellemeler tamamlandı.", "Updates completed.")), errors.length ? "warn" : "success");
    } finally { working = false; by("stop-engine-queue").classList.add("d-none"); await refresh(); }
  }
  async function rollback(id, kind) {
    if (working) return;
    const x = state.engines[id];
    const msg = kind === "data" ? tr(`"${x.display_name}" için önceki doğrulanmış veri sürümüne dönülsün mü?`, `Restore previous verified data generation for "${x.display_name}"?`) : tr(`"${x.display_name}" için önceki doğrulanmış motor sürümüne dönülsün mü?`, `Restore previous verified engine generation for "${x.display_name}"?`);
    if (!await scannerConfirm(msg)) return;
    working = true; renderRows();
    try {
      const r = await post("/api/engines/rollback", { id, kind });
      await refresh();
      alertBox(kind === "data" ? tr("Veri geri alma tamamlandı.", "Data rollback complete.") : tr("Motor geri alma tamamlandı. Sürüm: ", "Engine rollback complete. Version: ") + (r.version || ""), "success");
    } catch (e) { alertBox(localizeError(e.message), "error"); }
    finally { working = false; await refresh(); }
  }

  by("select-all-engines").addEventListener("change", e => {
    for (const c of by("engine-admin-table").querySelectorAll("input.engine-select:not(:disabled)")) {
      c.checked = e.target.checked;
      if (c.checked) selected.add(c.value); else selected.delete(c.value);
    }
    syncSelection();
  });
  by("clear-engines").onclick = () => { selected.clear(); renderRows(); };
  by("check-engines").onclick = check;
  by("bulk-engines").onclick = () => updateMany([...selected].filter(id => state.engines[id] && state.engines[id].installed !== "not installed"));
  by("stop-engine-queue").onclick = () => { stopQueued = true; by("stop-engine-queue").disabled = true; alertBox(tr("Geçerli işlem tamamlanacak; sıradaki güncellemeler başlatılmayacak.", "Current transaction will finish; remaining updates will not start."), "warn"); };
  by("auto-engines").onchange = async e => { try { await post("/api/engines/auto", { enabled: e.target.checked }); await refresh(); } catch (err) { alertBox(localizeError(err.message), "error"); await refresh(); } };
  by("engine-import").onsubmit = async e => {
    e.preventDefault();
    if (working) return;
    const form = by("engine-import");
    const fd = new FormData(form);
    const sha = String(fd.get("sha256") || "").toLowerCase();
    if (!/^[a-f0-9]{64}$/.test(sha)) { alertBox(tr("SHA-256 64 karakterlik onaltılık özet olmalıdır.", "SHA-256 must be a 64-character hexadecimal digest."), "error"); return; }
    if (!fd.get("file") || !fd.get("file").name) { alertBox(tr("Çevrimdışı paket dosyası seçin.", "Choose an offline package file."), "error"); return; }
    fd.set("sha256", sha);
    const x = state.engines[fd.get("id")];
    if (!await scannerConfirm(tr(`"${x?.display_name || fd.get("id")}" için ${fd.get("kind")} paketi bağımsız doğrulanmış özetle kurulsun mu?`, `Install ${fd.get("kind")} package for "${x?.display_name || fd.get("id")}" with the independently verified digest?`))) return;
    working = true; renderRows();
    try {
      alertBox(tr("Paket yükleniyor, doğrulanıyor ve hazırlanıyor…", "Uploading, verifying and staging package…"), "info");
      const r = await fetch("/api/engines/import", { method: "POST", body: fd });
      let j = {}; try { j = await r.json(); } catch (_) {}
      if (!r.ok) { const d = j.detail ?? j.error ?? r.status; throw Error(typeof d === "string" ? d : (d.message || JSON.stringify(d))); }
      form.reset();
      alertBox(tr("Doğrulanmış kurulum tamamlandı.", "Verified installation complete."), "success");
      await refresh();
    } catch (err) { alertBox(tr("Paket kurulamadı: ", "Package could not be installed: ") + localizeError(err.message), "error"); }
    finally { working = false; await refresh(); }
  };
  async function automatic() {
    if (working || checking) return;
    try {
      await refresh();
      if (state.auto_check && (!state.checked_at || Date.now() - Date.parse(state.checked_at) > 86400000) && !state.busy) await check();
    } catch (_) {}
  }
  refresh().catch(e => alertBox(localizeError(e.message), "error"));
  setInterval(automatic, 60000);
})();
