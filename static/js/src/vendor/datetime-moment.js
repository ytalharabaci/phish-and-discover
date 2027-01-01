/*!
 * DataTables date/time sorting plug-in using Moment.js.
 *
 * Registers $.fn.dataTable.moment(format) so that table columns holding
 * Moment-parseable dates are detected and sorted chronologically instead of
 * lexically. Requires jQuery, Moment.js and DataTables to be loaded first
 * (they are concatenated ahead of this file in the vendor bundle).
 *
 * Source: https://datatables.net/plug-ins/sorting/datetime-moment
 * License: MIT (© SpryMedia Ltd)
 */
(function (factory) {
    if (typeof define === 'function' && define.amd) {
        // AMD
        define(['jquery', 'moment', 'datatables.net'], function ($) {
            return factory($, window, document);
        });
    }
    else if (typeof exports === 'object') {
        // CommonJS
        module.exports = function (root, $) {
            if (!root) {
                root = window;
            }
            if (!$ || !$.fn.dataTable) {
                $ = require('datatables.net')(root, $).$;
            }
            return factory($, root, root.document);
        };
    }
    else {
        // Browser
        factory(jQuery, window, document);
    }
}(function ($, window, document) {

    $.fn.dataTable.moment = function (format, locale, reverseEmpties) {
        var types = $.fn.dataTable.ext.type;

        // Add type detection
        types.detect.unshift(function (d) {
            if (d === '' || d === null) {
                // Null and empty values are acceptable
                return 'moment-' + format;
            }

            if (typeof d === 'string') {
                d = d.replace(/(<.*?>)|(\r?\n|\r)/g, '').trim();
            }

            return window.moment(d, format, locale, true).isValid() ?
                'moment-' + format :
                null;
        });

        // Add sorting method - use an integer for the sorting
        types.order['moment-' + format + '-pre'] = function (d) {
            if (typeof d === 'string') {
                d = d.replace(/(<.*?>)|(\r?\n|\r)/g, '').trim();
            }

            return !window.moment(d, format, locale, true).isValid() ?
                (reverseEmpties ? -Infinity : Infinity) :
                parseInt(window.moment(d, format, locale, true).format('x'), 10);
        };
    };

}));
