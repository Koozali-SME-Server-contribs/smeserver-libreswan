document.addEventListener('DOMContentLoaded', function () {
    const ckaidSelect = document.getElementById('leftckaid');
    const rsaTextarea = document.getElementById('leftrsasig');

    if (!ckaidSelect || !rsaTextarea) {
        return;
    }

    let pubkeysMap = {};
    try {
        pubkeysMap = JSON.parse(ckaidSelect.dataset.pubkeys || '{}');
    } catch (e) {
        console.error('Erreur de lecture data-pubkeys:', e);
    }

    function updateRsaPubkey() {
        const selectedCkaid = ckaidSelect.value;
        rsaTextarea.value = pubkeysMap[selectedCkaid] || '';
    }

    ckaidSelect.addEventListener('change', updateRsaPubkey);
});

