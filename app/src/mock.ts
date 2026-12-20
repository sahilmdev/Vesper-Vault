// In-memory stand-in for the Rust backend, used ONLY when the UI is opened in a normal browser
// for design preview. It does no real encryption and is never used inside the desktop app.
// Sample data below is fake.
import type { VaultData } from './types';

const now = Date.now();
const day = 86400000;
const f = (label: string, value: string, kind: string = 'text') => ({ id: Math.random().toString(36).slice(2), label, value, kind });

export function sampleVault(): VaultData {
  return {
    version: 1,
    createdAt: now - 400 * day,
    settings: { helloEnabled: true, pinHash: 'mock' },
    audit: [{ at: now - day, type: 'unlock' }],
    folders: [
      { id: 'email', name: 'Email', parentId: null, color: '#c96f4a', order: 0 },
      { id: 'gmail', name: 'Gmail', parentId: 'email', color: '#c96f4a', order: 0 },
      { id: 'outlook', name: 'Outlook', parentId: 'email', color: '#3f7fcf', order: 1 },
      { id: 'banks', name: 'Banks', parentId: null, color: '#5c9a6b', order: 1 },
      { id: 'sbi', name: 'SBI', parentId: 'banks', color: '#3f7fcf', order: 0 },
      { id: 'icici', name: 'ICICI', parentId: 'banks', color: '#c94a6f', order: 1 },
      { id: 'hdfc', name: 'HDFC', parentId: 'banks', color: '#8a6fc9', order: 2 },
      { id: 'social', name: 'Social', parentId: null, color: '#8a6fc9', order: 2 },
      { id: 'work', name: 'Work', parentId: null, color: '#c9a24a', order: 3 },
      { id: 'home', name: 'Home & Wi-Fi', parentId: null, color: '#4aa3a8', order: 4 },
    ],
    entries: [
      e('1', 'gmail', 'Personal Gmail', 'Email', [f('Email', 'arjun.demo@gmail.com', 'email'), f('Password', 'k7#Rq!vZ2m@Lp9$wX4', 'password'), f('Recovery phone', '+91 98000 00010', 'phone'), f('Website', 'https://mail.google.com', 'url')], 'Primary account. Recovery codes are in the attachment.', true, 3),
      e('2', 'gmail', 'Work Gmail', 'Email', [f('Email', 'arjun.work@gmail.com', 'email'), f('Password', 'Tz8&nQ3!hW6^pL1#', 'password')], '', false, 14),
      e('3', 'gmail', 'Old Gmail', 'Email', [f('Email', 'arjun.2014@gmail.com', 'email'), f('Password', 'summer2014', 'password')], '', false, 1500),
      e('4', 'outlook', 'Outlook', 'Email', [f('Email', 'arjun@outlook.com', 'email'), f('Password', 'Mv5!yC9@rT2&eK', 'password')], '', false, 150),
      e('5', 'sbi', 'SBI Savings', 'Bank account', [f('Username', 'arjun_sbi'), f('Password', 'Qx4$Jm8!Vr2@Nb7', 'password'), f('Account number', '30210045482100'), f('IFSC', 'SBIN0001234'), f('CIF', '88402213091'), f('Branch', 'Andheri West'), f('Transaction password', 'Qx4$Jm8!Vr2@Nb7', 'password'), f('Website', 'https://onlinesbi.sbi', 'url')], 'Transaction password is the same as login — change it.', true, 1),
      e('6', 'icici', 'ICICI Coral', 'Card', [f('Cardholder', 'ARJUN MEHTA'), f('Card number', '4375118022909012', 'hidden'), f('Expiry', '08/29'), f('CVV', '123', 'hidden'), f('PIN', '4419', 'password')], '', false, 30),
      e('7', 'hdfc', 'HDFC NetBanking', 'Bank account', [f('Customer ID', '55120098'), f('Password', 'Hd!9xP#2vQ7@zL', 'password'), f('Website', 'https://netbanking.hdfcbank.com', 'url')], '', false, 60),
      e('8', 'social', 'Instagram', 'Login', [f('Username', '@arjun.frames'), f('Password', 'iG7^wQ2!mZ9#', 'password')], '', false, 6),
      e('9', 'social', 'LinkedIn', 'Login', [f('Email', 'arjun.demo@gmail.com', 'email'), f('Password', 'summer2014', 'password')], '', false, 400),
      e('10', 'work', 'GitHub', 'Login', [f('Username', 'arjun-dev'), f('Password', 'Gh#5vN9!qW2@xT7', 'password'), f('Website', 'https://github.com', 'url')], '', true, 0),
      e('11', 'home', 'Home Wi-Fi', 'Wi-Fi', [f('Network name', 'Mehta_5G'), f('Password', 'coffee-window-orbit-42', 'password'), f('Security', 'WPA3')], '', false, 240),
    ],
  } as VaultData;
}

function e(id: string, folderId: string, title: string, type: string, fields: any[], notes: string, favorite: boolean, ageDays: number) {
  return { id, folderId, title, type, fields, notes, tags: type === 'Bank account' ? ['finance'] : [], favorite, attachments: [], history: [], createdAt: now - 500 * day, updatedAt: now - ageDays * day, passwordChangedAt: now - ageDays * day };
}

let stored: string | null = null;
let unlocked = false;
let quick = false;
let failures = 0;
let config: any = {};
const MOCK_PASSWORD = 'demo';

function wrong(msg: string) {
  failures++;
  if (failures >= 15) { failures = 0; return 'LOCKED:1800'; }
  return `${msg}|${15 - failures}`;
}

export async function mockInvoke(cmd: string, a: any): Promise<unknown> {
  await new Promise(r => setTimeout(r, cmd === 'unlock' ? 350 : 30));
  switch (cmd) {
    case 'app_info':
      return { config, defaultVaultPath: 'C:\\Users\\you\\AppData\\Roaming\\com.localvault.app\\vaults\\personal.vault', vaultExists: !/[?&]fresh/.test(location.search), lockout: { locked: false, secondsLeft: 0, attemptsLeft: 15 - failures, failedSinceSuccess: failures }, helloAvailable: true, unlocked, quickPin: quick, quickHello: quick, vaultPath: 'C:\\Users\\you\\AppData\\Roaming\\com.localvault.app\\vaults\\personal.vault' };
    case 'set_config': config = a.config; return;
    case 'vault_exists': return /personal\.vault$/.test(a.path) && (stored !== null || !/[?&]fresh/.test(location.search));
    case 'create_vault': stored = a.initial; unlocked = true; return { recoveryKey: 'K7QM-2XPA-9RTD-LW4E-HN6B-ZC3F-YV8J-SG5U', path: a.path };
    case 'unlock':
      if (a.password !== MOCK_PASSWORD) throw wrong('Wrong password or key file');
      unlocked = true; failures = 0; stored ??= JSON.stringify(sampleVault());
      return { data: stored, failedSinceSuccess: 0, path: a.path };
    case 'unlock_recovery': unlocked = true; stored ??= JSON.stringify(sampleVault()); return { data: stored, failedSinceSuccess: 0, path: a.path };
    case 'quick_unlock_pin': if (a.pin !== '1234') throw wrong('Wrong PIN'); unlocked = true; quick = false; return { data: stored, failedSinceSuccess: 0, path: '' };
    case 'quick_unlock_hello': unlocked = true; quick = false; return { data: stored, failedSinceSuccess: 0, path: '' };
    case 'hello_check': return true;
    case 'lock': unlocked = false; quick = !a.full; return;
    case 'save': stored = a.data; return config.backupFolder && /[?&]nousb/.test(location.search) ? `The second backup could not be saved to ${config.backupFolder}. Check that the drive is connected and has free space.` : null;
    case 'verify_master': case 'change_password': if (a.password !== undefined && a.password !== MOCK_PASSWORD) throw wrong('Wrong password or key file'); if (a.currentPassword !== undefined && a.currentPassword !== MOCK_PASSWORD) throw wrong('Wrong password or key file'); return true;
    case 'regenerate_recovery': return 'NEW1-KEY2-ABCD-EFGH-IJKL-MNOP-QRST-UVWX';
    case 'vault_meta': return { path: 'C:\\Users\\you\\AppData\\Roaming\\com.localvault.app\\vaults\\personal.vault', keyfile: false, created: Math.floor(now / 1000) - 400 * 86400, size: 48213, backupDir: 'C:\\Users\\you\\AppData\\Roaming\\com.localvault.app\\vaults\\personal-backups' };
    case 'hash_pin': if (!/^\d{6,12}$/.test(a.pin)) throw 'PIN must be 6 to 12 digits'; return 'mock';
    case 'touch': case 'set_unsaved': case 'open_link': return;
    case 'copy_secret': try { await navigator.clipboard.writeText(a.text); } catch { /* preview only */ } return;
    case 'backups_info': return { dir: 'C:\\…\\personal-backups', files: [{ name: 'personal-20261209-101500-ab12.vault', path: '', size: 48100 }] };
    case 'read_text_file': return 'name,url,username,password,note\nExample,https://example.com,demo,Ex@mple-Pass-9,Imported note\n';
    case 'read_file_base64': return { name: 'recovery-codes.txt', size: 24, data: btoa('CODE-1111\nCODE-2222\n') };
    default: return;
  }
}

export async function mockDialog(kind: string, _title: string, def?: string): Promise<string | null> {
  if (kind === 'save' && /vault be saved/.test(_title)) return 'C:\\Users\\you\\Documents\\family.vault';
  if (kind === 'save') return def || 'C:\\Users\\you\\Documents\\export';
  if (kind === 'folder') return 'D:\\VaultBackups';
  return 'C:\\Users\\you\\Documents\\file.csv';
}
