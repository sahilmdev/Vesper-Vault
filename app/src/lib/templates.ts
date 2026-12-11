import type { Field, FieldKind } from '../types';
import { uid } from './random';

/** Templates only *suggest* fields. Every field may be left empty or removed; nothing is required. */
export interface Template {
  type: string;
  fields: [string, FieldKind][];
}

export const TEMPLATES: Template[] = [
  { type: 'Login', fields: [['Username', 'text'], ['Password', 'password'], ['Website', 'url']] },
  { type: 'Email', fields: [['Email', 'email'], ['Password', 'password'], ['Recovery email', 'email'], ['Recovery phone', 'phone'], ['Website', 'url']] },
  { type: 'Bank account', fields: [['Account holder', 'text'], ['Account number', 'hidden'], ['IFSC', 'text'], ['Customer ID', 'text'], ['Net banking ID', 'text'], ['Password', 'password'], ['Transaction password', 'password'], ['MPIN', 'password'], ['UPI PIN', 'password'], ['Branch', 'text'], ['Website', 'url']] },
  { type: 'Card', fields: [['Cardholder', 'text'], ['Card number', 'hidden'], ['Expiry', 'text'], ['CVV', 'hidden'], ['PIN', 'password'], ['Bank', 'text']] },
  { type: 'Identity', fields: [['Full name', 'text'], ['Date of birth', 'date'], ['Aadhaar', 'hidden'], ['PAN', 'hidden'], ['Passport', 'hidden'], ['Driving licence', 'hidden'], ['Phone', 'phone'], ['Email', 'email'], ['Address', 'multiline']] },
  { type: 'Wi-Fi', fields: [['Network name', 'text'], ['Password', 'password'], ['Security', 'text']] },
  { type: 'Secure note', fields: [] },
  { type: 'Software licence', fields: [['Product', 'text'], ['Licence key', 'hidden'], ['Registered email', 'email'], ['Purchase date', 'date']] },
  { type: 'SSH key', fields: [['Host', 'text'], ['Username', 'text'], ['Private key', 'multiline'], ['Passphrase', 'password'], ['Public key', 'multiline']] },
  { type: 'Server', fields: [['Host', 'text'], ['Port', 'number'], ['Username', 'text'], ['Password', 'password'], ['Database', 'text']] },
  { type: 'Crypto wallet', fields: [['Wallet', 'text'], ['Address', 'text'], ['Seed phrase', 'hidden'], ['Wallet password', 'password']] },
  { type: 'Insurance', fields: [['Provider', 'text'], ['Policy number', 'text'], ['Renewal date', 'date'], ['Agent phone', 'phone'], ['Website', 'url']] },
  { type: 'Custom', fields: [] },
];

export function fieldsFor(type: string): Field[] {
  const t = TEMPLATES.find(t => t.type === type) ?? TEMPLATES[0];
  return t.fields.map(([label, kind]) => ({ id: uid(), label, kind, value: '' }));
}

export const FIELD_KINDS: { kind: FieldKind; label: string }[] = [
  { kind: 'text', label: 'Text' },
  { kind: 'password', label: 'Password' },
  { kind: 'hidden', label: 'Hidden text' },
  { kind: 'email', label: 'Email' },
  { kind: 'url', label: 'Website' },
  { kind: 'phone', label: 'Phone' },
  { kind: 'number', label: 'Number' },
  { kind: 'date', label: 'Date' },
  { kind: 'multiline', label: 'Long text' },
  { kind: 'link', label: 'Link to entry' },
];

export const isSecretKind = (k: FieldKind) => k === 'password' || k === 'hidden';
