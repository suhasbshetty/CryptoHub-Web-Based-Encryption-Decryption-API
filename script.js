const categorySelect = document.getElementById('category');
const algorithmSelect = document.getElementById('algorithm');
const symKeyInputs = document.getElementById('symmetric-key-inputs');
const asymKeyInputs = document.getElementById('asymmetric-key-inputs');
const dhInputs = document.getElementById('dh-inputs');
const genKeyBtn = document.getElementById('gen-key-btn');
const actionBtn1 = document.getElementById('action-btn-1');
const actionBtn2 = document.getElementById('action-btn-2');
const outputArea = document.getElementById('output');
const plaintextInput = document.getElementById('plaintext');
const themeToggleBtn = document.getElementById('theme-toggle');

const algorithms = {
    symmetric: ['AES', 'DES', 'RC4'],
    asymmetric: ['RSA', 'DSA', 'Diffie-Hellman']
};

// Init
updateAlgorithms();
loadTheme();

categorySelect.addEventListener('change', updateAlgorithms);
algorithmSelect.addEventListener('change', updateUI);
genKeyBtn.addEventListener('click', generateKey);
actionBtn1.addEventListener('click', handleAction1);
actionBtn2.addEventListener('click', handleAction2);
themeToggleBtn.addEventListener('click', toggleTheme);

function toggleTheme() {
    document.body.classList.toggle('light-theme');
    const isLight = document.body.classList.contains('light-theme');
    localStorage.setItem('theme', isLight ? 'light' : 'dark');
    updateThemeIcon(isLight);
}

function loadTheme() {
    const savedTheme = localStorage.getItem('theme');
    if (savedTheme === 'light') {
        document.body.classList.add('light-theme');
        updateThemeIcon(true);
    } else {
        updateThemeIcon(false);
    }
}

function updateThemeIcon(isLight) {
    const icon = themeToggleBtn.querySelector('i');
    if (isLight) {
        icon.classList.remove('fa-sun');
        icon.classList.add('fa-moon');
    } else {
        icon.classList.remove('fa-moon');
        icon.classList.add('fa-sun');
    }
}

function updateAlgorithms() {
    const cat = categorySelect.value;
    algorithmSelect.innerHTML = '';
    algorithms[cat].forEach(algo => {
        const option = document.createElement('option');
        option.value = algo;
        option.textContent = algo;
        algorithmSelect.appendChild(option);
    });
    updateUI();
}

function updateUI() {
    const algo = algorithmSelect.value;
    const cat = categorySelect.value;

    // Reset visibility
    symKeyInputs.style.display = 'none';
    asymKeyInputs.style.display = 'none';
    dhInputs.style.display = 'none';
    actionBtn2.style.display = 'inline-block';

    if (cat === 'symmetric') {
        symKeyInputs.style.display = 'block';
        actionBtn1.textContent = 'Encrypt';
        actionBtn2.textContent = 'Decrypt';
        genKeyBtn.style.display = 'none'; // Manual entry for sym usually, or random
    } else {
        if (algo === 'RSA') {
            asymKeyInputs.style.display = 'block';
            actionBtn1.textContent = 'Encrypt';
            actionBtn2.textContent = 'Decrypt';
            genKeyBtn.style.display = 'inline-block';
        } else if (algo === 'DSA') {
            asymKeyInputs.style.display = 'block';
            actionBtn1.textContent = 'Sign';
            actionBtn2.textContent = 'Verify';
            genKeyBtn.style.display = 'inline-block';
        } else if (algo === 'Diffie-Hellman') {
            dhInputs.style.display = 'block';
            actionBtn1.textContent = 'Calculate Public Key (A)';
            actionBtn2.textContent = 'Calculate Shared Secret'; // Or just one button
            genKeyBtn.style.display = 'none'; // We load params automatically
            loadDHParams();
        }
    }
}

async function generateKey() {
    const algo = algorithmSelect.value;
    if (algo === 'RSA') {
        const res = await fetch('/api/asymmetric/rsa/keygen', { method: 'POST' });
        const data = await res.json();
        document.getElementById('pub-key').value = data.publicKey;
        document.getElementById('priv-key').value = data.privateKey;
    } else if (algo === 'DSA') {
        const res = await fetch('/api/asymmetric/dsa/keygen', { method: 'POST' });
        const data = await res.json();
        document.getElementById('pub-key').value = data.publicKey;
        document.getElementById('priv-key').value = data.privateKey;
    }
}

async function handleAction1() {
    const cat = categorySelect.value;
    const algo = algorithmSelect.value;
    const text = plaintextInput.value;

    if (cat === 'symmetric') {
        const key = document.getElementById('sym-key').value;
        if (!key) return alert('Please enter a key');

        const res = await fetch('/api/symmetric/encrypt', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ algo, key, plaintext: text })
        });
        const data = await res.json();
        if (data.error) return alert(data.error);
        outputArea.value = data.ciphertext;
        if (data.iv) document.getElementById('sym-iv').value = data.iv;
    } else if (algo === 'RSA') {
        const pubKey = document.getElementById('pub-key').value;
        if (!pubKey) return alert('Please generate or enter keys');

        const res = await fetch('/api/asymmetric/rsa/encrypt', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ publicKey: pubKey, plaintext: text })
        });
        const data = await res.json();
        if (data.error) return alert(data.error);
        outputArea.value = data.ciphertext;
    } else if (algo === 'DSA') {
        const privKey = document.getElementById('priv-key').value;
        if (!privKey) return alert('Please generate keys');

        const res = await fetch('/api/asymmetric/dsa/sign', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ privateKey: privKey, plaintext: text })
        });
        const data = await res.json();
        if (data.error) return alert(data.error);
        outputArea.value = data.signature;
    } else if (algo === 'Diffie-Hellman') {
        // Calculate Public Key A = g^a mod p
        const p = document.getElementById('dh-p').value;
        const g = document.getElementById('dh-g').value;
        const a = document.getElementById('dh-priv').value;

        if (!a) return alert('Enter a private integer (a)');

        const res = await fetch('/api/asymmetric/dh/calculate', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ base: g, exponent: a, modulus: p })
        });
        const data = await res.json();
        document.getElementById('dh-pub').value = data.result;
        outputArea.value = "Public Key (A) calculated: " + data.result;
    }
}

async function handleAction2() {
    const cat = categorySelect.value;
    const algo = algorithmSelect.value;
    const text = outputArea.value; // Usually we decrypt the output, but user might paste into input. 
    // For better UX, let's assume we decrypt what's in the "Input" if it looks like ciphertext, 
    // OR we decrypt what's in the Output box? 
    // Standard flow: User puts Ciphertext in Input box to decrypt.
    // Let's use the main input box for everything to keep it simple, user has to swap.
    // OR we can read from the output box if input is empty? No, let's stick to Input box.

    const inputContent = plaintextInput.value;

    if (cat === 'symmetric') {
        const key = document.getElementById('sym-key').value;
        const iv = document.getElementById('sym-iv').value;

        const res = await fetch('/api/symmetric/decrypt', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ algo, key, ciphertext: inputContent, iv })
        });
        const data = await res.json();
        if (data.error) return alert(data.error);
        outputArea.value = data.plaintext;
    } else if (algo === 'RSA') {
        const privKey = document.getElementById('priv-key').value;

        const res = await fetch('/api/asymmetric/rsa/decrypt', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ privateKey: privKey, ciphertext: inputContent })
        });
        const data = await res.json();
        if (data.error) return alert(data.error);
        outputArea.value = data.plaintext;
    } else if (algo === 'DSA') {
        const pubKey = document.getElementById('pub-key').value;
        const signature = inputContent; // In this flow, we need signature AND original text.
        // This UI is a bit tricky for Verify. We need 2 inputs.
        // Let's prompt or assume signature is in input and we verify against what? 
        // Usually verify(msg, sig). 
        // Let's ask user to put "Message|Signature" or just use a prompt for now.
        // Or we can use the Output box as the Signature input?
        // Let's try: Input = Message, Output (or prompt) = Signature.
        // Actually, let's just use a prompt for the signature to verify.
        const sig = prompt("Enter the signature to verify:");
        if (!sig) return;

        const res = await fetch('/api/asymmetric/dsa/verify', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ publicKey: pubKey, plaintext: inputContent, signature: sig })
        });
        const data = await res.json();
        if (data.error) return alert(data.error);
        alert(data.valid ? 'Signature VALID' : 'Signature INVALID');
    } else if (algo === 'Diffie-Hellman') {
        // Calculate Shared Secret s = B^a mod p
        // We need B (other's public key).
        const B = prompt("Enter other party's Public Key (B):");
        if (!B) return;

        const p = document.getElementById('dh-p').value;
        const a = document.getElementById('dh-priv').value;

        const res = await fetch('/api/asymmetric/dh/calculate', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ base: B, exponent: a, modulus: p })
        });
        const data = await res.json();
        outputArea.value = "Shared Secret: " + data.result;
    }
}

async function loadDHParams() {
    const res = await fetch('/api/asymmetric/dh/params');
    const data = await res.json();
    document.getElementById('dh-p').value = data.p;
    document.getElementById('dh-g').value = data.g;
}
