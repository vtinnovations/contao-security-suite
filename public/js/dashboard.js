/*
 * Contao Security Suite
 * Package: vtinnovations/contao-security-suite
 * Copyright: V&T Innovations Team
 * Licence: proprietary
 * Website: https://www.v-t.one
 *
 * Progressive enhancement for the Security Dashboard. The dashboard is fully
 * readable without JavaScript: every chart is pre-rendered server-side and the
 * default period is already visible. This script only adds the period switch,
 * the legend series toggles and the website selector navigation.
 */
(function () {
    'use strict';

    function ready(fn) {
        if (document.readyState !== 'loading') {
            fn();
        } else {
            document.addEventListener('DOMContentLoaded', fn);
        }
    }

    function initRangeSwitch(root) {
        var group = root.querySelector('[data-secsuite-range]');
        if (!group) {
            return;
        }

        var buttons = Array.prototype.slice.call(group.querySelectorAll('button[data-range]'));
        var panels = Array.prototype.slice.call(root.querySelectorAll('[data-secsuite-activity-panel]'));

        function activate(range) {
            buttons.forEach(function (btn) {
                btn.setAttribute('aria-pressed', String(btn.dataset.range === range));
            });
            panels.forEach(function (panel) {
                panel.hidden = panel.dataset.secsuiteActivityPanel !== range;
            });
        }

        buttons.forEach(function (btn) {
            btn.addEventListener('click', function () {
                activate(btn.dataset.range);
            });
        });
    }

    function initLegendToggles(root) {
        Array.prototype.slice.call(root.querySelectorAll('[data-secsuite-legend] [data-series]')).forEach(function (item) {
            item.addEventListener('click', function () {
                var pressed = item.getAttribute('aria-pressed') !== 'false';
                item.setAttribute('aria-pressed', String(!pressed));

                Array.prototype.slice.call(
                    root.querySelectorAll('.secsuite-series-line[data-series="' + item.dataset.series + '"]')
                ).forEach(function (line) {
                    line.hidden = pressed;
                });
            });
        });
    }

    function initSiteSelect(root) {
        var select = root.querySelector('[data-secsuite-site]');
        if (!select) {
            return;
        }

        select.addEventListener('change', function () {
            var url = new URL(window.location.href);
            url.searchParams.set('site', select.value);
            window.location.href = url.toString();
        });
    }

    ready(function () {
        var root = document.querySelector('[data-secsuite]');
        if (!root) {
            return;
        }

        initRangeSwitch(root);
        initLegendToggles(root);
        initSiteSelect(root);
        root.classList.add('secsuite--ready');
    });
})();
