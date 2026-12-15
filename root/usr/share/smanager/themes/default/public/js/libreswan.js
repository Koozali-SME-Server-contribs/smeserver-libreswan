/*
 * libreswan panel: when the address type involves a dynamic address,
 * adjust startup, remote gateway and UDP encapsulation accordingly
 * (stattodyn: remote is dynamic -> auto=add, right=%any,
 *  dyntostat: local is dynamic -> auto=start; both -> encapsulation=auto
 *  unless the admin already forced auto or yes)
 */
document.addEventListener('DOMContentLoaded', function () {
    var iptype = document.getElementById('iptype');
    if (!iptype) {
        return;
    }
    var autostart  = document.getElementById('auto');
    var encaps     = document.getElementById('forceencaps');
    var right      = document.getElementById('right');

    function setEncapsAuto() {
        if (encaps && (encaps.value === '' || encaps.value === 'no')) {
            encaps.value = 'auto';
        }
    }

    function adapt() {
        var v = iptype.value;
        if (v === 'stattodyn') {
            if (autostart) {
                autostart.value = 'add';
            }
            if (right) {
                right.value = '%any';
            }
            setEncapsAuto();
        } else if (v === 'dyntostat') {
            if (autostart) {
                autostart.value = 'start';
            }
            setEncapsAuto();
        }
    }

    iptype.addEventListener('change', adapt);
});
