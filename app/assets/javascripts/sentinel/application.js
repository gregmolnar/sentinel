(function () {
  "use strict";

  // Confirmation prompts for destructive buttons: <form data-confirm="...">
  document.addEventListener("submit", function (e) {
    var form = e.target;
    var message = form.getAttribute && form.getAttribute("data-confirm");
    if (message && !window.confirm(message)) e.preventDefault();
  });

  // Visual condition builder, kept in sync with the JSON textarea it enhances.
  function Builder(root) {
    this.root = root;
    this.textarea = document.getElementById(root.dataset.target);
    this.operators = JSON.parse(root.dataset.operators);
    this.unary = JSON.parse(root.dataset.unary || "[]");
    this.fieldList = root.dataset.fieldList;
    this.tree = this.parse(this.textarea.value);
    this.textarea.closest(".json-editor").hidden = true;
    this.textarea.addEventListener("input", this.onJsonInput.bind(this));

    var toggle = document.createElement("button");
    toggle.type = "button";
    toggle.className = "btn small builder-toggle";
    toggle.textContent = "Edit as JSON";
    toggle.addEventListener("click", this.toggleJson.bind(this, toggle));
    root.after(toggle);

    this.render();
  }

  Builder.prototype.parse = function (text) {
    try {
      var tree = JSON.parse(text || "{}");
      if (Array.isArray(tree)) tree = { match: "all", conditions: tree };
      if (!tree.conditions) tree = tree.field ? { match: "all", conditions: [tree] } : { match: "all", conditions: [] };
      return tree;
    } catch (_) {
      return { match: "all", conditions: [] };
    }
  };

  Builder.prototype.toggleJson = function (button) {
    var editor = this.textarea.closest(".json-editor");
    editor.hidden = !editor.hidden;
    this.root.hidden = !editor.hidden;
    button.textContent = editor.hidden ? "Edit as JSON" : "Use visual builder";
    if (editor.hidden) { this.tree = this.parse(this.textarea.value); this.render(); }
  };

  Builder.prototype.onJsonInput = function () {
    try { JSON.parse(this.textarea.value); this.tree = this.parse(this.textarea.value); } catch (_) { /* wait for valid JSON */ }
  };

  Builder.prototype.sync = function () {
    this.textarea.value = JSON.stringify(this.tree, null, 2);
  };

  Builder.prototype.render = function () {
    this.root.innerHTML = "";
    this.root.appendChild(this.renderGroup(this.tree, null));
    this.sync();
  };

  Builder.prototype.el = function (tag, attrs, children) {
    var node = document.createElement(tag);
    Object.keys(attrs || {}).forEach(function (k) {
      if (k === "text") node.textContent = attrs[k];
      else if (k === "className") node.className = attrs[k];
      else node.setAttribute(k, attrs[k]);
    });
    (children || []).forEach(function (c) { if (c) node.appendChild(c); });
    return node;
  };

  Builder.prototype.renderGroup = function (group, parent) {
    var self = this;
    var box = this.el("div", { className: "group" });

    var mode = this.el("select", { "aria-label": "Match mode" });
    [["all", "ALL of these match"], ["any", "ANY of these match"], ["none", "NONE of these match"]].forEach(function (o) {
      var opt = self.el("option", { value: o[0], text: o[1] });
      if ((group.match || "all") === o[0]) opt.selected = true;
      mode.appendChild(opt);
    });
    mode.addEventListener("change", function () { group.match = mode.value; self.sync(); });

    var head = this.el("div", { className: "group-head" }, [mode]);
    if (parent) {
      var remove = this.el("button", { type: "button", className: "btn small remove", text: "Remove group" });
      remove.addEventListener("click", function () {
        parent.conditions.splice(parent.conditions.indexOf(group), 1);
        self.render();
      });
      head.appendChild(remove);
    }
    box.appendChild(head);

    group.conditions = group.conditions || [];
    if (group.conditions.length === 0 && !parent) {
      box.appendChild(this.el("div", { className: "muted small", text: "No conditions: every event with a matching name counts." }));
    }
    group.conditions.forEach(function (child) {
      box.appendChild(child.conditions ? self.renderGroup(child, group) : self.renderLeaf(child, group));
    });

    var addCond = this.el("button", { type: "button", className: "btn small", text: "+ Condition" });
    addCond.addEventListener("click", function () {
      group.conditions.push({ field: "", operator: "eq", value: "" });
      self.render();
    });
    var addGroup = this.el("button", { type: "button", className: "btn small", text: "+ Group" });
    addGroup.addEventListener("click", function () {
      group.conditions.push({ match: "any", conditions: [{ field: "", operator: "eq", value: "" }] });
      self.render();
    });
    box.appendChild(this.el("div", { className: "group-actions" }, [addCond, addGroup]));
    return box;
  };

  Builder.prototype.renderLeaf = function (cond, parent) {
    var self = this;
    var field = this.el("input", { type: "text", placeholder: "field, e.g. status or metadata.login", "aria-label": "Field" });
    if (this.fieldList) field.setAttribute("list", this.fieldList);
    field.value = cond.field || "";
    field.addEventListener("input", function () { cond.field = field.value.trim(); self.sync(); });

    var op = this.el("select", { "aria-label": "Operator" });
    Object.keys(this.operators).forEach(function (key) {
      var opt = self.el("option", { value: key, text: self.operators[key] });
      if (cond.operator === key) opt.selected = true;
      op.appendChild(opt);
    });

    var value = this.el("input", { type: "text", placeholder: "value", "aria-label": "Value" });
    value.value = Array.isArray(cond.value) ? cond.value.join(", ") : (cond.value == null ? "" : cond.value);
    var updateValueState = function () {
      var unary = self.unary.indexOf(op.value) !== -1;
      value.disabled = unary;
      value.placeholder = unary ? "(no value)" : (/(^|_)(in|cidr)$/.test(op.value) ? "comma separated" : "value");
      if (unary) delete cond.value;
    };
    op.addEventListener("change", function () { cond.operator = op.value; updateValueState(); self.sync(); });
    value.addEventListener("input", function () { cond.value = value.value; self.sync(); });
    updateValueState();

    var remove = this.el("button", { type: "button", className: "btn small remove", text: "✕", title: "Remove condition" });
    remove.addEventListener("click", function () {
      parent.conditions.splice(parent.conditions.indexOf(cond), 1);
      self.render();
    });

    return this.el("div", { className: "leaf" }, [field, op, value, remove]);
  };

  document.querySelectorAll("[data-condition-builder]").forEach(function (root) { new Builder(root); });

  // Async IP intelligence loader: fetches uncached IP info without blocking page load.
  document.querySelectorAll("[data-ip-intel-url]").forEach(function (box) {
    var url = box.getAttribute("data-ip-intel-url");
    if (!url || !window.fetch) return;

    fetch(url, { credentials: "same-origin", headers: { "Accept": "text/html" } })
      .then(function (resp) {
        if (!resp.ok || resp.status === 204) throw new Error("lookup unavailable");
        return resp.text();
      })
      .then(function (html) {
        if (!html || !html.trim()) return;
        var wrapper = document.createElement("div");
        wrapper.innerHTML = html.trim();
        var card = wrapper.firstElementChild;
        if (!card) return;
        var score = card.getAttribute("data-abuse-score");
        if (score !== null && score !== "") {
          document.querySelectorAll("[data-ip-intel-score]").forEach(function (el) {
            el.textContent = score + "/100";
          });
        }
        box.replaceWith(card);
      })
      .catch(function () {
        var status = box.querySelector("[data-ip-intel-status]");
        if (status) status.textContent = "Could not load IP intelligence.";
      });
  });
})();
