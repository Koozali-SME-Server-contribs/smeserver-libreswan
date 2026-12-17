/*
 * libreswan panel: when the address type involves a dynamic address,
 * adjust startup, remote gateway and UDP encapsulation accordingly
 * (stattodyn: remote is dynamic -> auto=add, right=%any,
 *  dyntostat: local is dynamic -> auto=start; both -> encapsulation=auto
 *  unless the admin already forced auto or yes)
 */

/*
 * libreswan panel: adjust startup, remote gateway and UDP encapsulation
 * based on the selected address type (static, stattodyn, dyntostat).
 */
document.addEventListener('DOMContentLoaded', function () {
    var iptype    = document.querySelector('select[name="iptype"]') || document.getElementById('iptype');
    if (!iptype) {
        return;
    }
    var autostart = document.querySelector('select[name="auto"]') || document.getElementById('auto');
    var encaps    = document.querySelector('select[name="forceencaps"]') || document.getElementById('forceencaps');
    var right     = document.querySelector('input[name="right"]') || document.getElementById('right');

    function clearAnyFromRight() {
        if (right && right.value.trim() === '%any') {
            right.value = '';
        }
    }

    function adapt() {
        var v = iptype.value;

        if (v === 'stattodyn') {
            if (right) {
                right.value = '%any';
            }
            if (autostart && autostart.value === 'add') {
                autostart.value = 'start';
            }
            if (encaps) {
                encaps.value = 'auto';
            }
        } else if (v === 'dyntostat') {
            if (autostart) {
                autostart.value = 'add';
            }
            if (encaps && encaps.value !== 'yes' && encaps.value !== 'auto') {
                encaps.value = 'yes';
            }
            clearAnyFromRight();
        } else if (v === 'static') {
            clearAnyFromRight();
        }
    }

    iptype.addEventListener('change', adapt);
});

