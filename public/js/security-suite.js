/*
 * Contao Security Suite
 * Package: vtinnovations/contao-security-suite
 * Copyright: V&T Innovations Team
 * Licence: proprietary
 * Website: https://www.v-t.one
 *
 * Loaded on every Security Suite screen. Everything degrades gracefully:
 *
 *  - the tab navigation is plain links and needs no JavaScript;
 *  - state-changing buttons that carry `data-secsuite-confirm` fall back to a
 *    normal submit when this script is absent (the server still re-checks the
 *    request token and the permission);
 *  - "Fix all issues" controls are plain links to the server-rendered
 *    remediation plan (`?remediate=plan`) without JavaScript, and are enhanced
 *    here into the custom in-suite confirmation dialog.
 *
 * The confirmation dialog is a native <dialog> rendered once in the page shell:
 * it gives us the backdrop, focus trap, Esc-to-close and focus restoration for
 * free, and we only add the content and the accessible labelling.
 */
(function () {
    'use strict';

    /* ---------------------------------------------------------------- tabs */

    function revealActiveTab() {
        var active = document.querySelector('.secsuite-tabs__item.is-active');

        if (!active || typeof active.scrollIntoView !== 'function') {
            return;
        }

        try {
            active.scrollIntoView({ block: 'nearest', inline: 'center' });
        } catch (e) {
            active.scrollIntoView();
        }
    }

    /* ------------------------------------------------------- CSP screen */

    function enhanceCsp() {
        var form = document.querySelector('[data-secsuite-csp-form]');

        if (form) {
            var setAll = function (checked) {
                var boxes = form.querySelectorAll('[data-secsuite-csp-preset]');
                for (var i = 0; i < boxes.length; i++) {
                    boxes[i].checked = checked;
                    var label = boxes[i].closest('.secsuite-preset');
                    if (label) { label.classList.toggle('is-on', checked); }
                }
            };
            var selectAll = form.querySelector('[data-secsuite-csp-selectall]');
            var clearAll = form.querySelector('[data-secsuite-csp-clearall]');
            if (selectAll) { selectAll.addEventListener('click', function () { setAll(true); }); }
            if (clearAll) { clearAll.addEventListener('click', function () { setAll(false); }); }

            form.addEventListener('change', function (e) {
                if (e.target && e.target.matches('[data-secsuite-csp-preset]')) {
                    var label = e.target.closest('.secsuite-preset');
                    if (label) { label.classList.toggle('is-on', e.target.checked); }
                }
            });
        }

        var site = document.querySelector('[data-secsuite-csp-site]');
        if (site) {
            site.addEventListener('change', function () {
                var selector = site.closest('form');
                if (selector) { selector.submit(); }
            });
        }
    }

    /* -------------------------------------------------- confirmation dialog */

    var dialog = null;
    var lastTrigger = null;

    function getDialog() {
        if (dialog === null) {
            dialog = document.querySelector('[data-secsuite-dialog]');
        }
        return dialog;
    }

    function text(node, value) {
        if (node) { node.textContent = value || ''; }
    }

    /*
     * Opens the shared dialog.
     *
     * @param {Object} opts
     *   title        {string}
     *   intro        {string}
     *   confirmLabel {string}
     *   cancelLabel  {string}
     *   fix          {string[]}  bullet list of what will be fixed
     *   manual       {string[]}  bullet list of what needs a person
     *   confirmItems {string[]}  bullet list of fixes that need the confirmation the dialog itself provides
     *   fixHead      {string}
     *   confirmHead  {string}
     *   manualHead   {string}
     *   warning      {string}
     *   tone         {string}   data-token value for the icon ('warning' default)
     *   onConfirm    {Function}
     */
    function openDialog(opts) {
        var d = getDialog();
        if (!d || typeof d.showModal !== 'function') {
            // No <dialog> support at all: fall back to letting the caller proceed.
            if (opts.onConfirm) { opts.onConfirm(); }
            return;
        }

        lastTrigger = document.activeElement;

        text(d.querySelector('[data-secsuite-dialog-title]'), opts.title);
        text(d.querySelector('[data-secsuite-dialog-intro]'), opts.intro);
        text(d.querySelector('[data-secsuite-dialog-confirm]'), opts.confirmLabel);
        text(d.querySelector('[data-secsuite-dialog-cancel]'), opts.cancelLabel);

        d.setAttribute('data-token', opts.tone || 'warning');

        buildList(d.querySelector('[data-secsuite-dialog-fix]'), d.querySelector('[data-secsuite-dialog-fix-head]'), opts.fixHead, opts.fix);
        buildList(d.querySelector('[data-secsuite-dialog-confirmitems]'), d.querySelector('[data-secsuite-dialog-confirmitems-head]'), opts.confirmHead, opts.confirmItems);
        buildList(d.querySelector('[data-secsuite-dialog-review]'), d.querySelector('[data-secsuite-dialog-review-head]'), opts.reviewHead, opts.review);
        buildList(d.querySelector('[data-secsuite-dialog-manual]'), d.querySelector('[data-secsuite-dialog-manual-head]'), opts.manualHead, opts.manual);

        var warn = d.querySelector('[data-secsuite-dialog-warning]');
        if (warn) {
            var warnText = typeof opts.warning === 'string' ? opts.warning.trim() : '';
            // Never render an icon-only / empty callout (#20).
            warn.hidden = warnText === '';
            text(warn.querySelector('span'), warnText);
        }

        var confirmBtn = d.querySelector('[data-secsuite-dialog-confirm]');
        var newConfirm = confirmBtn.cloneNode(true); // drop any previous listener
        // Do not carry the previous submission's disabled state into the next
        // confirmation. Otherwise the next action is inert until a reload.
        newConfirm.disabled = false;
        confirmBtn.parentNode.replaceChild(newConfirm, confirmBtn);
        newConfirm.addEventListener('click', function () {
            newConfirm.disabled = true;
            d.close('confirm');
            if (opts.onConfirm) { opts.onConfirm(); }
        });

        d.addEventListener('close', function onClose() {
            d.removeEventListener('close', onClose);
            if (lastTrigger && typeof lastTrigger.focus === 'function') {
                lastTrigger.focus();
            }
        });

        d.showModal();

        var cancel = d.querySelector('[data-secsuite-dialog-cancel]');
        if (cancel) { cancel.focus(); }
    }

    function buildList(ul, head, headText, items) {
        if (!ul) { return; }
        ul.innerHTML = '';
        var clean = (Array.isArray(items) ? items : []).filter(function (item) {
            return typeof item === 'string' ? item.trim() !== '' : item != null;
        });
        var has = clean.length > 0;
        // No empty section: hide both the heading and the list when there is nothing to list (#20).
        if (head) { head.hidden = !has; if (has) { text(head.querySelector('span') || head, headText); } }
        ul.hidden = !has;
        if (!has) { return; }
        clean.forEach(function (item) {
            var li = document.createElement('li');
            li.textContent = item;
            ul.appendChild(li);
        });
    }

    /* Legacy data-secsuite-confirm buttons → the same custom dialog, never a browser-native popup. */
    function enhanceConfirms() {
        document.addEventListener('click', function (e) {
            var el = e.target && e.target.closest ? e.target.closest('[data-secsuite-confirm]') : null;
            if (!el || el.getAttribute('data-secsuite-confirmed') === '1') {
                return;
            }
            e.preventDefault();

            var i18n = readI18n();
            openDialog({
                title: el.getAttribute('data-secsuite-confirm-title') || i18n.confirmTitle,
                intro: el.getAttribute('data-secsuite-confirm'),
                confirmLabel: el.getAttribute('data-secsuite-confirm-label') || i18n.apply,
                cancelLabel: i18n.cancel,
                warning: el.getAttribute('data-secsuite-confirm-warning') || '',
                tone: el.getAttribute('data-secsuite-confirm-tone') || 'warning',
                onConfirm: function () {
                    el.setAttribute('data-secsuite-confirmed', '1');
                    if (el.tagName === 'BUTTON' && el.form) {
                        var confirmationField = el.getAttribute('data-secsuite-confirm-field');
                        if (confirmationField) {
                            var acknowledged = document.createElement('input');
                            acknowledged.type = 'hidden';
                            acknowledged.name = confirmationField;
                            acknowledged.value = '1';
                            el.form.appendChild(acknowledged);
                        }
                        if (el.name) {
                            var hidden = document.createElement('input');
                            hidden.type = 'hidden';
                            hidden.name = el.name;
                            hidden.value = el.value;
                            el.form.appendChild(hidden);
                        }
                        // The clicked button is the submitter: its formaction / formmethod must survive the
                        // confirmation, otherwise e.g. "Apply to website root" would silently post to "save".
                        if (el.form.requestSubmit) {
                            el.form.requestSubmit(el);
                        } else {
                            if (el.getAttribute('formaction')) {
                                el.form.action = el.getAttribute('formaction');
                            }
                            el.form.submit();
                        }
                    } else if (el.tagName === 'A' && el.href) {
                        window.location.href = el.href;
                    } else {
                        el.click();
                    }
                }
            });
        });
    }

    /* "Fix all issues" links / buttons → confirmation dialog → POST to the bulk endpoint. */
    function enhanceFixAll() {
        document.addEventListener('click', function (e) {
            var el = e.target && e.target.closest ? e.target.closest('[data-secsuite-fixall]') : null;
            if (!el) { return; }

            var payload;
            try {
                payload = JSON.parse(el.getAttribute('data-secsuite-fixall'));
            } catch (err) {
                return; // let the link fall through to the server-rendered plan
            }
            if (!payload || !payload.url || !payload.token) {
                return;
            }

            e.preventDefault();

            var i18n = readI18n();
            openDialog({
                title: payload.title || i18n.confirmTitle,
                intro: payload.intro || i18n.confirmIntro,
                confirmLabel: payload.confirmLabel || i18n.fixAll,
                cancelLabel: i18n.cancel,
                fixHead: payload.fixHead || '',
                manualHead: payload.manualHead || '',
                reviewHead: payload.reviewHead || '',
                confirmHead: payload.confirmHead || '',
                confirmItems: payload.confirm || [],
                fix: payload.fix || [],
                manual: payload.manual || [],
                review: payload.review || [],
                warning: payload.warning || '',
                tone: 'warning',
                onConfirm: function () {
                    submitBulk(payload);
                }
            });
        });
    }

    function submitBulk(payload) {
        var form = document.createElement('form');
        form.method = 'post';
        form.action = payload.url;
        form.style.display = 'none';

        addField(form, 'REQUEST_TOKEN', payload.token);
        addField(form, 'scope', payload.scope || 'global');
        addField(form, 'confirm_all', '1');
        if (payload.section) { addField(form, 'section', payload.section); }
        if (payload.category) { addField(form, 'category', payload.category); }
        Object.keys(payload.params || {}).forEach(function (k) {
            addField(form, k, payload.params[k]);
        });

        document.body.appendChild(form);
        form.submit();
    }

    function addField(form, name, value) {
        var input = document.createElement('input');
        input.type = 'hidden';
        input.name = name;
        input.value = value;
        form.appendChild(input);
    }

    function readI18n() {
        var node = document.querySelector('[data-secsuite-i18n]');
        if (!node) {
            return { confirmTitle: 'Confirm security fixes', confirmIntro: '', apply: 'Apply fixes', fixAll: 'Fix all issues', cancel: 'Cancel' };
        }
        try {
            return JSON.parse(node.getAttribute('data-secsuite-i18n'));
        } catch (e) {
            return { confirmTitle: 'Confirm security fixes', confirmIntro: '', apply: 'Apply fixes', fixAll: 'Fix all issues', cancel: 'Cancel' };
        }
    }

    /* Prevent a double-run: disable a submitted bulk form's buttons. */
    function guardDoubleSubmit() {
        document.addEventListener('submit', function (e) {
            var form = e.target;
            if (!form || !form.matches || !form.matches('[data-secsuite-bulk-form]')) {
                return;
            }
            var buttons = form.querySelectorAll('button[type="submit"], input[type="submit"]');
            for (var i = 0; i < buttons.length; i++) {
                buttons[i].disabled = true;
            }
        });
    }

    function boot() {
        revealActiveTab();
        enhanceCsp();
        enhanceConfirms();
        enhanceFixAll();
        guardDoubleSubmit();
    }

    if (document.readyState !== 'loading') {
        boot();
    } else {
        document.addEventListener('DOMContentLoaded', boot);
    }
})();
