(() => {
  "use strict";

  const $ = (selector) => document.querySelector(selector);
  const $$ = (selector) => [...document.querySelectorAll(selector)];
  let csrfToken = "";
  let currentUser = null;
  let authMode = "login";
  let toastTimer;

  function showToast(message) {
    const toast = $("#toast");
    toast.textContent = message;
    toast.classList.add("show");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => toast.classList.remove("show"), 2600);
  }

  function setMessage(message, isError = false) {
    const target = $("#auth-message");
    target.textContent = message;
    target.classList.toggle("error", isError);
  }

  async function api(url, options = {}) {
    const headers = { ...(options.headers || {}) };
    if (options.body && !(options.body instanceof FormData)) {
      headers["Content-Type"] = "application/json";
    }
    if (options.method && options.method !== "GET" && csrfToken) {
      headers["X-CSRF-Token"] = csrfToken;
    }
    const response = await fetch(url, {
      credentials: "same-origin",
      ...options,
      headers
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) {
      const error = new Error(data.error || "Request failed.");
      error.status = response.status;
      throw error;
    }
    return data;
  }

  function setView(name) {
    $$(".view").forEach((view) => view.classList.toggle("active", view.id === "view-" + name));
    $$(".nav-item").forEach((button) => button.classList.toggle("active", button.dataset.view === name));
    window.scrollTo({ top: 0, behavior: "smooth" });
    if (name === "account" && currentUser) loadNotes();
    if (name === "scanner" && !currentUser) {
      $("#scan-results").innerHTML = '<div class="empty-state"><span>◈</span><strong>Sign in required</strong><p>Open Account & notes and sign in before running the local self-check.</p></div>';
    }
  }

  function renderUser() {
    const signedIn = Boolean(currentUser);
    $("#top-username").textContent = signedIn ? currentUser.username.toUpperCase() : "GUEST";
    $("#avatar").textContent = signedIn ? currentUser.username.slice(0, 1).toUpperCase() : "N";
    $("#top-role").textContent = signedIn ? currentUser.role.toUpperCase() : "OFFLINE";
    $("#account-state").textContent = signedIn ? currentUser.username.toUpperCase() : "GUEST";
    $("#account-detail").textContent = signedIn ? "Local account active" : "Sign in to save local notes";
    $("#auth-form").hidden = signedIn;
    $("#logout").hidden = !signedIn;
    $("#auth-hint").hidden = signedIn;
    $("#note-text").disabled = !signedIn;
    $("#save-note").disabled = !signedIn;
    $("#admin-panel").hidden = !signedIn || currentUser.role !== "admin";
    if (signedIn) {
      $("#auth-panel .panel-head h2").textContent = "Signed in";
      $("#auth-panel .panel-head .eyebrow").textContent = "LOCAL IDENTITY";
      loadNotes();
      if (currentUser.role === "admin") loadAdmin();
    } else {
      $("#auth-panel .panel-head h2").textContent = "Welcome to NEXUS";
      $("#auth-panel .panel-head .eyebrow").textContent = "IDENTITY";
      $("#notes-list").innerHTML = '<div class="empty-note">Sign in to keep notes on this computer.</div>';
    }
  }

  function setAuthMode(mode) {
    authMode = mode;
    $$(".auth-tab").forEach((tab) => tab.classList.toggle("active", tab.dataset.auth === mode));
    $("#auth-submit").innerHTML = (mode === "login" ? "Sign in" : "Create account") + " <span>↗</span>";
    $("#password").autocomplete = mode === "login" ? "current-password" : "new-password";
    $("#auth-hint").textContent = mode === "login"
      ? "Use a made-up test account. Never reuse a real password."
      : "The first account in a fresh local store becomes the admin. Use test-only credentials.";
    setMessage("");
  }

  async function loadNotes() {
    if (!currentUser) return;
    try {
      const data = await api("/api/notes");
      const list = $("#notes-list");
      list.replaceChildren();
      if (!data.notes.length) {
        const empty = document.createElement("div");
        empty.className = "empty-note";
        empty.textContent = "No notes yet. Save your first learning note above.";
        list.append(empty);
        return;
      }
      data.notes.forEach((note) => {
        const item = document.createElement("article");
        item.className = "note-item";
        const paragraph = document.createElement("p");
        paragraph.textContent = note.text;
        const time = document.createElement("time");
        time.textContent = new Date(note.createdAt).toLocaleString();
        item.append(paragraph, time);
        list.append(item);
      });
    } catch (error) {
      showToast(error.message);
    }
  }

  async function loadAdmin() {
    try {
      const data = await api("/api/admin/summary");
      const root = $("#admin-summary");
      root.replaceChildren();
      const counts = document.createElement("div");
      counts.innerHTML = '<span>LOCAL USERS<strong>' + Number(data.totalUsers) + '</strong></span><span>PRIVATE NOTES<strong>' + Number(data.totalNotes) + '</strong></span>';
      const users = document.createElement("div");
      users.className = "admin-users";
      data.users.forEach((user) => {
        const row = document.createElement("div");
        row.className = "admin-user";
        const name = document.createElement("span");
        name.textContent = "#" + user.id + "  " + user.username;
        const role = document.createElement("em");
        role.textContent = user.role.toUpperCase();
        row.append(name, role);
        users.append(row);
      });
      root.append(counts, users);
    } catch (error) {
      showToast(error.message);
    }
  }

  async function init() {
    try {
      const data = await api("/api/session");
      csrfToken = data.csrfToken;
      currentUser = data.user;
      renderUser();
    } catch (error) {
      showToast("Could not connect to the local server.");
    }
  }

  $$(".nav-item").forEach((button) => button.addEventListener("click", () => setView(button.dataset.view)));
  $$("[data-go]").forEach((button) => button.addEventListener("click", () => setView(button.dataset.go)));
  $$(".auth-tab").forEach((tab) => tab.addEventListener("click", () => setAuthMode(tab.dataset.auth)));

  $("#auth-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    setMessage("Working...");
    const username = $("#username").value.trim();
    const password = $("#password").value;
    try {
      const data = await api("/api/" + (authMode === "login" ? "login" : "register"), {
        method: "POST",
        body: JSON.stringify({ username, password })
      });
      currentUser = data.user;
      csrfToken = data.csrfToken;
      $("#password").value = "";
      setMessage("");
      renderUser();
      showToast("Identity verified. Welcome, " + currentUser.username + ".");
    } catch (error) {
      setMessage(error.message, true);
    }
  });

  $("#logout").addEventListener("click", async () => {
    try {
      await api("/api/logout", { method: "POST", body: "{}" });
      currentUser = null;
      const data = await api("/api/session");
      csrfToken = data.csrfToken;
      renderUser();
      setAuthMode("login");
      showToast("Signed out.");
    } catch (error) {
      showToast(error.message);
    }
  });

  $("#note-text").addEventListener("input", () => {
    $("#note-count").textContent = $("#note-text").value.length + " / 240";
  });

  $("#note-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    const text = $("#note-text").value.trim();
    if (!text) return;
    try {
      await api("/api/notes", { method: "POST", body: JSON.stringify({ text }) });
      $("#note-text").value = "";
      $("#note-count").textContent = "0 / 240";
      await loadNotes();
      showToast("Note saved locally.");
    } catch (error) {
      showToast(error.message);
    }
  });

  $("#run-idor").addEventListener("click", async () => {
    const button = $("#run-idor");
    const result = $("#idor-result");
    button.disabled = true;
    button.textContent = "Requesting demo object...";
    result.hidden = false;
    result.textContent = "Sending a request to the local training endpoint...";
    try {
      const data = await api("/api/lab/idor?userId=2");
      const heading = document.createElement("strong");
      heading.textContent = "LESSON RESULT — AUTHORIZATION CHECK MISSING";
      const explanation = document.createElement("p");
      explanation.textContent = "The demo endpoint returned a fictional private record without checking who requested it. In a real application, that would be an access-control flaw. This record is hard-coded training data and is not connected to user accounts.";
      const pre = document.createElement("pre");
      pre.textContent = JSON.stringify(data.profile, null, 2);
      result.replaceChildren(heading, explanation, pre);
    } catch (error) {
      result.textContent = error.message;
    } finally {
      button.disabled = false;
      button.innerHTML = 'Run the IDOR lesson <span>↗</span>';
    }
  });

  $("#run-protected").addEventListener("click", async () => {
    const rawId = $("#protected-profile-id").value;
    const result = $("#protected-result");
    result.hidden = false;
    result.textContent = "Checking the protected profile route...";
    if (!/^[1-9][0-9]{0,5}$/.test(rawId)) {
      result.textContent = "Enter a valid positive profile ID.";
      return;
    }
    try {
      const data = await api("/api/profile/" + encodeURIComponent(rawId));
      const heading = document.createElement("strong");
      heading.textContent = "ACCESS GRANTED";
      const detail = document.createElement("p");
      detail.textContent = "The server allowed this request because the signed-in account owns this profile or has the admin role.";
      const pre = document.createElement("pre");
      pre.textContent = JSON.stringify(data.profile, null, 2);
      result.replaceChildren(heading, detail, pre);
    } catch (error) {
      const heading = document.createElement("strong");
      heading.textContent = error.status === 403 ? "ACCESS DENIED — CHECK WORKED" : "REQUEST BLOCKED";
      const detail = document.createElement("p");
      detail.textContent = error.message;
      result.replaceChildren(heading, detail);
    }
  });

  $("#run-scan").addEventListener("click", async () => {
    const results = $("#scan-results");
    const summary = $("#scan-summary");
    results.innerHTML = '<div class="empty-state"><span>⌕</span><strong>Review in progress...</strong><p>Checking the current app configuration.</p></div>';
    summary.hidden = true;
    try {
      const data = await api("/api/security-check");
      summary.hidden = false;
      summary.textContent = "RESULT: " + data.passed + " / " + data.total + " CONFIGURATION CHECKS PASSED — " + data.note;
      results.replaceChildren();
      data.checks.forEach((check) => {
        const row = document.createElement("div");
        row.className = "scan-row";
        const mark = document.createElement("span");
        mark.className = "check-mark" + (check.ok ? "" : " fail");
        mark.textContent = check.ok ? "✓" : "!";
        const body = document.createElement("div");
        const name = document.createElement("strong");
        name.textContent = check.name;
        const detail = document.createElement("p");
        detail.textContent = check.detail;
        body.append(name, detail);
        const state = document.createElement("span");
        state.className = "scan-state" + (check.ok ? "" : " fail");
        state.textContent = check.ok ? "PASS" : "REVIEW";
        row.append(mark, body, state);
        results.append(row);
      });
    } catch (error) {
      results.innerHTML = '<div class="empty-state"><span>!</span><strong>Could not run the scan</strong><p>' + escapeText(error.message) + '</p></div>';
    }
  });

  function escapeText(value) {
    return String(value).replace(/[&<>"']/g, (character) => ({
      "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
    })[character]);
  }

  function updateClock() {
    $("#clock").textContent = new Date().toLocaleTimeString("en-GB", { hour12: false });
  }
  updateClock();
  setInterval(updateClock, 1000);
  init();
})();
