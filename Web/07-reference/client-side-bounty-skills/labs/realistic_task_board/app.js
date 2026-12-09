(() => {
  "use strict";

  const STORAGE_KEY = "daymark.tasks.v1";
  const STATUSES = ["todo", "doing", "done"];
  const STATUS_NAMES = { todo: "To do", doing: "In progress", done: "Done" };
  const $ = (id) => document.getElementById(id);
  const dialog = $("taskDialog");
  const form = $("taskForm");
  const titleInput = $("taskTitle");
  const descriptionInput = $("taskDescription");
  const statusInput = $("taskStatus");
  const dueInput = $("taskDue");
  const searchInput = $("searchInput");
  const statusFilter = $("statusFilter");
  const dueFilter = $("dueFilter");
  const toast = $("toast");
  const dateFormatter = new Intl.DateTimeFormat("en", { month: "short", day: "numeric" });
  const fullDateFormatter = new Intl.DateTimeFormat("en", { month: "long", day: "numeric", year: "numeric" });

  let tasks = loadTasks();
  let editingId = null;
  let previewTask = null;
  let toastTimer = null;

  function localDateKey(date) {
    const pad = (number) => String(number).padStart(2, "0");
    return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}`;
  }

  function dateAfter(days) {
    const date = new Date();
    date.setHours(12, 0, 0, 0);
    date.setDate(date.getDate() + days);
    return localDateKey(date);
  }

  function dateFromKey(key) {
    const [year, month, day] = key.split("-").map(Number);
    return new Date(year, month - 1, day, 12);
  }

  function validDateKey(key) {
    if (key === "") return true;
    if (typeof key !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(key)) return false;
    return localDateKey(dateFromKey(key)) === key;
  }

  function sampleTasks() {
    const now = new Date().toISOString();
    return [
      { id: "sample-launch-plan", title: "Outline the autumn launch", description: "Turn the kickoff notes into a one-page plan with milestones and owners.", status: "todo", due: dateAfter(2) },
      { id: "sample-feedback", title: "Review customer interview notes", description: "Pull out the recurring requests and share three clear takeaways with the team.", status: "todo", due: dateAfter(5) },
      { id: "sample-check-in", title: "Book a design check-in", description: "Find a half hour next week to review the new workspace screens.", status: "todo", due: "" },
      { id: "sample-dashboard", title: "Polish the dashboard prototype", description: "Tighten the empty states and check the layout at smaller screen sizes.", status: "doing", due: dateAfter(1) },
      { id: "sample-hand-off", title: "Prepare the product handoff", description: "Gather the latest screens, notes, and open questions in one place.", status: "doing", due: dateAfter(-1) },
      { id: "sample-goals", title: "Set this month's priorities", description: "Choose the three outcomes that will make the biggest difference.", status: "done", due: dateAfter(-3) },
      { id: "sample-inbox", title: "Tidy up the project inbox", description: "Archive old threads and turn the remaining requests into clear next steps.", status: "done", due: "" }
    ].map((task) => ({ ...task, createdAt: now, updatedAt: now }));
  }

  function normalizeTask(raw) {
    if (!raw || typeof raw !== "object") return null;
    if (typeof raw.id !== "string" || !/^[a-zA-Z0-9_-]{1,80}$/.test(raw.id)) return null;
    if (typeof raw.title !== "string" || !raw.title.trim() || raw.title.length > 120) return null;
    if (typeof raw.description !== "string" || raw.description.length > 2000) return null;
    if (!STATUSES.includes(raw.status) || !validDateKey(raw.due)) return null;
    return {
      id: raw.id,
      title: raw.title.trim(),
      description: raw.description.trim(),
      status: raw.status,
      due: raw.due,
      createdAt: typeof raw.createdAt === "string" ? raw.createdAt : new Date().toISOString(),
      updatedAt: typeof raw.updatedAt === "string" ? raw.updatedAt : new Date().toISOString()
    };
  }

  function loadTasks() {
    try {
      const stored = localStorage.getItem(STORAGE_KEY);
      if (stored === null) {
        const initial = sampleTasks();
        localStorage.setItem(STORAGE_KEY, JSON.stringify(initial));
        return initial;
      }
      const parsed = JSON.parse(stored);
      if (!Array.isArray(parsed)) return sampleTasks();
      const seen = new Set();
      return parsed.map(normalizeTask).filter((task) => {
        if (!task || seen.has(task.id)) return false;
        seen.add(task.id);
        return true;
      });
    } catch {
      return sampleTasks();
    }
  }

  function persistTasks() {
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(tasks));
      return true;
    } catch {
      showToast("This browser couldn't save your changes.");
      return false;
    }
  }

  function createId() {
    if (window.crypto && typeof crypto.randomUUID === "function") return crypto.randomUUID();
    return `task-${Date.now()}-${Math.random().toString(36).slice(2, 10)}`;
  }

  function dueDetails(task) {
    if (!task.due) return { label: "No due date", kind: "", full: "No due date" };
    const formatted = dateFormatter.format(dateFromKey(task.due));
    const full = fullDateFormatter.format(dateFromKey(task.due));
    if (task.status === "done") return { label: `Due ${formatted}`, kind: "is-done", full: `Due ${full}` };
    if (task.due < dateAfter(0)) return { label: `Overdue · ${formatted}`, kind: "is-overdue", full: `Overdue since ${full}` };
    if (task.due === dateAfter(0)) return { label: "Due today", kind: "is-soon", full: `Due ${full}` };
    if (task.due <= dateAfter(7)) return { label: `Due ${formatted}`, kind: "is-soon", full: `Due ${full}` };
    return { label: `Due ${formatted}`, kind: "", full: `Due ${full}` };
  }

  function taskMatches(task) {
    const query = searchInput.value.trim().toLocaleLowerCase();
    if (query && !`${task.title} ${task.description}`.toLocaleLowerCase().includes(query)) return false;
    if (statusFilter.value !== "all" && task.status !== statusFilter.value) return false;
    const today = dateAfter(0);
    if (dueFilter.value === "overdue" && (!task.due || task.due >= today || task.status === "done")) return false;
    if (dueFilter.value === "next7" && (!task.due || task.due < today || task.due > dateAfter(7))) return false;
    if (dueFilter.value === "nodate" && task.due) return false;
    return true;
  }

  function sortTasks(a, b) {
    if (a.due && b.due && a.due !== b.due) return a.due.localeCompare(b.due);
    if (a.due && !b.due) return -1;
    if (!a.due && b.due) return 1;
    return b.updatedAt.localeCompare(a.updatedAt);
  }

  function createTaskCard(task) {
    const card = document.createElement("article");
    card.className = "task-card";
    card.dataset.taskId = task.id;
    card.dataset.status = task.status;

    const openButton = document.createElement("button");
    openButton.type = "button";
    openButton.className = "task-open";
    openButton.setAttribute("aria-label", `Open ${task.title}`);
    const title = document.createElement("span");
    title.className = "task-title";
    title.textContent = task.title;
    const description = document.createElement("span");
    description.className = `task-description${task.description ? "" : " is-empty"}`;
    description.textContent = task.description || "No description yet";
    openButton.append(title, description);
    openButton.addEventListener("click", () => openEditor(task.id));

    const footer = document.createElement("div");
    footer.className = "card-footer";
    const due = document.createElement("span");
    const dueInfo = dueDetails(task);
    due.className = `due-chip ${dueInfo.kind}`.trim();
    due.textContent = dueInfo.label;
    due.title = dueInfo.full;
    const shareButton = document.createElement("button");
    shareButton.type = "button";
    shareButton.className = "share-button";
    shareButton.setAttribute("aria-label", `Copy share link for ${task.title}`);
    shareButton.innerHTML = '<svg viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M9.5 12.5a4.5 4.5 0 0 0 6.4 0l2.2-2.2a4.5 4.5 0 0 0-6.4-6.4l-1.3 1.3M14.5 11.5a4.5 4.5 0 0 0-6.4 0l-2.2 2.2a4.5 4.5 0 0 0 6.4 6.4l1.3-1.3" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/></svg><span>Share</span>';
    shareButton.addEventListener("click", () => copyShareLink(task));
    footer.append(due, shareButton);
    card.append(openButton, footer);
    return card;
  }

  function render() {
    const visible = tasks.filter(taskMatches);
    const filtered = Boolean(searchInput.value.trim() || statusFilter.value !== "all" || dueFilter.value !== "all");
    $("totalCount").textContent = tasks.length;
    $("openCount").textContent = tasks.filter((task) => task.status !== "done").length;
    $("weekCount").textContent = tasks.filter((task) => task.status !== "done" && task.due >= dateAfter(0) && task.due <= dateAfter(7)).length;
    $("doneCount").textContent = tasks.filter((task) => task.status === "done").length;
    $("board").classList.toggle("single-column", statusFilter.value !== "all");
    $("clearFilters").hidden = !filtered;
    $("filterSummary").hidden = !filtered;
    $("filterSummary").textContent = `Showing ${visible.length} of ${tasks.length} ${tasks.length === 1 ? "task" : "tasks"}`;

    for (const status of STATUSES) {
      const column = document.querySelector(`.column[data-status="${status}"]`);
      const list = column.querySelector(".card-list");
      const matching = visible.filter((task) => task.status === status).sort(sortTasks);
      column.hidden = statusFilter.value !== "all" && statusFilter.value !== status;
      document.querySelector(`[data-count="${status}"]`).textContent = matching.length;
      list.replaceChildren();
      if (matching.length === 0) {
        const empty = document.createElement("div");
        empty.className = "empty-column";
        const message = document.createElement("p");
        const heading = document.createElement("strong");
        heading.textContent = filtered ? "No matching tasks" : "Nothing here yet";
        message.append(heading, document.createTextNode(filtered ? "Try another search or filter." : "Add a task to get started."));
        empty.append(message);
        list.append(empty);
      } else {
        for (const task of matching) list.append(createTaskCard(task));
      }
    }
    markSelectedCard(editingId);
  }

  function markSelectedCard(id) {
    document.querySelectorAll(".task-card").forEach((card) => {
      card.classList.toggle("is-selected", Boolean(id && card.dataset.taskId === id));
    });
  }

  function showDialog() {
    if (!dialog.open) dialog.showModal();
  }

  function openNew(status = "todo") {
    editingId = null;
    previewTask = null;
    clearTaskHash();
    form.reset();
    statusInput.value = status;
    $("titleError").hidden = true;
    $("dialogEyebrow").textContent = "ADD TO YOUR BOARD";
    $("dialogTitle").textContent = "New task";
    $("saveTask").textContent = "Create task";
    $("deleteTask").hidden = true;
    $("shareTask").hidden = true;
    form.hidden = false;
    $("sharedPreview").hidden = true;
    markSelectedCard(null);
    showDialog();
    requestAnimationFrame(() => titleInput.focus());
  }

  function openEditor(id, updateHash = true) {
    const task = tasks.find((item) => item.id === id);
    if (!task) return;
    editingId = id;
    previewTask = null;
    titleInput.value = task.title;
    descriptionInput.value = task.description;
    statusInput.value = task.status;
    dueInput.value = task.due;
    $("titleError").hidden = true;
    $("dialogEyebrow").textContent = "TASK DETAILS";
    $("dialogTitle").textContent = "Edit task";
    $("saveTask").textContent = "Save changes";
    $("deleteTask").hidden = false;
    $("shareTask").hidden = false;
    form.hidden = false;
    $("sharedPreview").hidden = true;
    markSelectedCard(id);
    if (updateHash) setTaskHash(task);
    showDialog();
    requestAnimationFrame(() => titleInput.focus());
  }

  function openSharedPreview(task) {
    editingId = null;
    previewTask = task;
    $("dialogEyebrow").textContent = "SHARED TASK";
    $("dialogTitle").textContent = "Task preview";
    $("previewStatus").textContent = STATUS_NAMES[task.status];
    $("previewTitle").textContent = task.title;
    $("previewDescription").textContent = task.description || "No description added.";
    $("previewDue").textContent = dueDetails(task).full;
    form.hidden = true;
    $("sharedPreview").hidden = false;
    markSelectedCard(null);
    showDialog();
    requestAnimationFrame(() => $("addSharedTask").focus());
  }

  function closeDialog() {
    if (dialog.open) dialog.close();
  }

  function clearTaskHash() {
    if (location.hash.startsWith("#task=")) history.replaceState(null, "", location.pathname + location.search);
  }

  function encodeSnapshot(task) {
    const snapshot = { v: 1, id: task.id, title: task.title, description: task.description, status: task.status, due: task.due };
    const bytes = new TextEncoder().encode(JSON.stringify(snapshot));
    let binary = "";
    for (const byte of bytes) binary += String.fromCharCode(byte);
    return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  function decodeSnapshot(token) {
    if (!token || token.length > 12000 || !/^[a-zA-Z0-9_-]+$/.test(token)) return null;
    try {
      const binary = atob(token.replace(/-/g, "+").replace(/_/g, "/"));
      const bytes = Uint8Array.from(binary, (character) => character.charCodeAt(0));
      const raw = JSON.parse(new TextDecoder().decode(bytes));
      if (raw.v !== 1) return null;
      return normalizeTask(raw);
    } catch {
      return null;
    }
  }

  function shareUrl(task) {
    const url = new URL(location.href);
    url.hash = `task=${encodeSnapshot(task)}`;
    return url.href;
  }

  function setTaskHash(task) {
    history.replaceState(null, "", shareUrl(task));
  }

  function syncFromHash() {
    if (!location.hash.startsWith("#task=")) {
      if (dialog.open && (editingId || previewTask)) closeDialog();
      return;
    }
    const shared = decodeSnapshot(location.hash.slice(6));
    if (!shared) {
      showToast("This task link could not be opened.");
      return;
    }
    const local = tasks.find((task) => task.id === shared.id);
    if (local) openEditor(local.id, false);
    else openSharedPreview(shared);
  }

  async function copyText(text) {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      try {
        await navigator.clipboard.writeText(text);
        return true;
      } catch { /* Use the local clipboard fallback below. */ }
    }
    const input = document.createElement("textarea");
    input.value = text;
    input.setAttribute("readonly", "");
    input.style.cssText = "position:fixed;left:-9999px;top:0;opacity:0";
    (dialog.open ? dialog : document.body).append(input);
    input.select();
    let copied = false;
    try { copied = document.execCommand("copy"); } catch { /* Clipboard access is optional. */ }
    input.remove();
    return copied;
  }

  async function copyShareLink(task) {
    const url = shareUrl(task);
    if (await copyText(url)) showToast("Task link copied. Anyone with it can view this snapshot.");
    else showToast("Could not copy the link in this browser.");
  }

  function showToast(message) {
    toast.textContent = message;
    toast.classList.add("is-visible");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => toast.classList.remove("is-visible"), 3600);
  }

  $("todayLabel").textContent = new Intl.DateTimeFormat("en", { weekday: "short", month: "short", day: "numeric" }).format(new Date());
  $("newTaskTop").addEventListener("click", () => openNew());
  document.querySelectorAll("[data-add]").forEach((button) => button.addEventListener("click", () => openNew(button.dataset.add)));
  $("closeDialog").addEventListener("click", closeDialog);
  $("cancelTask").addEventListener("click", closeDialog);
  $("closePreview").addEventListener("click", closeDialog);
  dialog.addEventListener("close", () => {
    editingId = null;
    previewTask = null;
    markSelectedCard(null);
    clearTaskHash();
  });
  titleInput.addEventListener("input", () => { $("titleError").hidden = true; });
  for (const input of [searchInput, statusFilter, dueFilter]) input.addEventListener(input === searchInput ? "input" : "change", render);
  $("clearFilters").addEventListener("click", () => {
    searchInput.value = "";
    statusFilter.value = "all";
    dueFilter.value = "all";
    render();
    searchInput.focus();
  });

  form.addEventListener("submit", (event) => {
    event.preventDefault();
    const title = titleInput.value.trim();
    if (!title) {
      $("titleError").hidden = false;
      titleInput.focus();
      return;
    }
    if (!validDateKey(dueInput.value)) {
      dueInput.focus();
      return;
    }
    const existing = editingId ? tasks.find((task) => task.id === editingId) : null;
    const now = new Date().toISOString();
    const task = {
      id: existing ? existing.id : createId(),
      title,
      description: descriptionInput.value.trim(),
      status: statusInput.value,
      due: dueInput.value,
      createdAt: existing ? existing.createdAt : now,
      updatedAt: now
    };
    if (existing) tasks = tasks.map((item) => item.id === existing.id ? task : item);
    else tasks.unshift(task);
    persistTasks();
    render();
    closeDialog();
    showToast(existing ? "Task updated." : "Task created.");
  });

  $("deleteTask").addEventListener("click", () => {
    const task = tasks.find((item) => item.id === editingId);
    if (!task || !window.confirm(`Delete “${task.title}”? This can't be undone.`)) return;
    tasks = tasks.filter((item) => item.id !== task.id);
    persistTasks();
    render();
    closeDialog();
    showToast("Task deleted.");
  });

  $("shareTask").addEventListener("click", () => {
    const task = tasks.find((item) => item.id === editingId);
    if (task) copyShareLink(task);
  });

  $("addSharedTask").addEventListener("click", () => {
    if (!previewTask) return;
    const now = new Date().toISOString();
    tasks.unshift({ ...previewTask, id: createId(), createdAt: now, updatedAt: now });
    persistTasks();
    render();
    closeDialog();
    showToast("Shared task added to your board.");
  });

  window.addEventListener("hashchange", syncFromHash);
  render();
  syncFromHash();
})();
