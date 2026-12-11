// Shared fake sample data for all design concepts. Nothing here is real.
window.VAULT = {
  folders: [
    { id: 'email', name: 'Email', kids: [{ id: 'gmail', name: 'Gmail' }, { id: 'outlook', name: 'Outlook' }] },
    { id: 'banks', name: 'Banks', kids: [{ id: 'sbi', name: 'SBI' }, { id: 'icici', name: 'ICICI' }, { id: 'hdfc', name: 'HDFC' }] },
    { id: 'social', name: 'Social' },
    { id: 'work', name: 'Work' },
    { id: 'home', name: 'Home' },
  ],
  entries: [
    { id: 1, f: 'gmail', path: 'Email / Gmail', t: 'Personal', s: 'arjun.demo@gmail.com', type: 'Login', pw: 'k7#Rq!vZ2m@Lp9$wX4', str: 4, mod: '3 days ago', fav: 1,
      fields: [['Email', 'arjun.demo@gmail.com'], ['Recovery phone', '+91 98••• •••10'], ['Website', 'mail.google.com']], note: 'Primary account. Recovery codes saved as attachment.' },
    { id: 2, f: 'gmail', path: 'Email / Gmail', t: 'Work', s: 'arjun.work@gmail.com', type: 'Login', pw: 'Tz8&nQ3!hW6^pL1#', str: 4, mod: '2 weeks ago', fields: [['Email', 'arjun.work@gmail.com']] },
    { id: 3, f: 'gmail', path: 'Email / Gmail', t: 'Old 2014', s: 'arjun.2014@gmail.com', type: 'Login', pw: 'summer2014', str: 1, mod: '4 years ago', fields: [['Email', 'arjun.2014@gmail.com']] },
    { id: 4, f: 'outlook', path: 'Email / Outlook', t: 'Outlook', s: 'arjun@outlook.com', type: 'Login', pw: 'Mv5!yC9@rT2&eK', str: 3, mod: '5 months ago', fields: [['Email', 'arjun@outlook.com']] },
    { id: 5, f: 'sbi', path: 'Banks / SBI', t: 'SBI Savings', s: 'A/c ending 4821', type: 'Bank account', pw: 'Qx4$Jm8!Vr2@Nb7', str: 4, mod: 'Yesterday', fav: 1,
      fields: [['Username', 'arjun_sbi'], ['Account number', '3021 0045 4821'], ['IFSC', 'SBIN0001234'], ['CIF', '8840 2213 091'], ['Branch', 'Andheri West'], ['Website', 'onlinesbi.sbi']],
      note: 'Transaction password is the same as login. Change it.' },
    { id: 6, f: 'icici', path: 'Banks / ICICI', t: 'ICICI Coral', s: 'Card ending 9012', type: 'Card', pw: '4419', str: 1, mod: '1 month ago', fields: [['Card number', '4375 1180 2290 9012'], ['Expiry', '08/29'], ['CVV', '•••']] },
    { id: 7, f: 'hdfc', path: 'Banks / HDFC', t: 'HDFC NetBanking', s: 'Customer ID 5512 0098', type: 'Bank account', pw: 'Hd!9xP#2vQ7@zL', str: 4, mod: '2 months ago', fields: [['Customer ID', '5512 0098']] },
    { id: 8, f: 'social', path: 'Social', t: 'Instagram', s: '@arjun.frames', type: 'Login', pw: 'iG7^wQ2!mZ9#', str: 3, mod: '6 days ago', fields: [['Username', '@arjun.frames']] },
    { id: 9, f: 'social', path: 'Social', t: 'LinkedIn', s: 'arjun.demo@gmail.com', type: 'Login', pw: 'summer2014', str: 1, mod: '1 year ago', fields: [['Email', 'arjun.demo@gmail.com']] },
    { id: 10, f: 'work', path: 'Work', t: 'GitHub', s: 'arjun-dev', type: 'Login', pw: 'Gh#5vN9!qW2@xT7', str: 4, mod: 'Today', fav: 1, fields: [['Username', 'arjun-dev']] },
    { id: 11, f: 'home', path: 'Home', t: 'Wi-Fi', s: 'Mehta_5G', type: 'Wi-Fi', pw: 'coffee-window-orbit-42', str: 3, mod: '8 months ago', fields: [['Network', 'Mehta_5G'], ['Security', 'WPA3']] },
  ],
};
window.esc = s => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;');
window.colorPw = (p, d = 'd', y = 'y') => [...p].map(c => /\d/.test(c) ? `<span class="${d}">${c}</span>` : /[^a-zA-Z0-9]/.test(c) ? `<span class="${y}">${esc(c)}</span>` : c).join('');
window.STR = ['', 'Weak', 'Fair', 'Good', 'Strong'];
