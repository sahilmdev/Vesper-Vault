export type FieldKind =
  | 'text' | 'password' | 'hidden' | 'email' | 'url' | 'phone'
  | 'number' | 'date' | 'multiline' | 'link';

export interface Field {
  id: string;
  label: string;
  value: string;
  kind: FieldKind;
}

export interface Attachment {
  id: string;
  name: string;
  size: number;
  mime: string;
  /** base64 contents, encrypted together with the rest of the vault */
  data: string;
  addedAt: number;
}

export interface HistoryItem {
  at: number;
  title: string;
  fields: Field[];
  notes: string;
}

export interface Entry {
  id: string;
  folderId: string | null;
  title: string;
  type: string;
  fields: Field[];
  notes: string;
  tags: string[];
  favorite: boolean;
  attachments: Attachment[];
  history: HistoryItem[];
  /** small custom icon as a data: URL */
  icon?: string;
  createdAt: number;
  updatedAt: number;
  lastUsedAt?: number;
  passwordChangedAt?: number;
  expiresAt?: number;
  deletedAt?: number;
}

export interface Folder {
  id: string;
  name: string;
  parentId: string | null;
  color: string;
  order: number;
}

export interface AuditEvent {
  at: number;
  type: string;
  detail?: string;
}

export interface VaultData {
  version: 1;
  createdAt: number;
  folders: Folder[];
  entries: Entry[];
  settings: { pinHash?: string; helloEnabled?: boolean };
  audit: AuditEvent[];
}

export type ThemeName = 'noir' | 'paper' | 'aurora';
export type FontName = 'geist' | 'inter' | 'manrope' | 'plex' | 'source-serif' | 'system';
export type MonoName = 'jetbrains' | 'geist-mono' | 'plex-mono';

export interface GeneratorOptions {
  mode: 'random' | 'passphrase' | 'pin';
  length: number;
  upper: boolean;
  lower: boolean;
  digits: boolean;
  symbols: boolean;
  avoidAmbiguous: boolean;
  words: number;
  separator: string;
  capitalize: boolean;
  addNumber: boolean;
  pinLength: number;
}

export interface AppConfig {
  theme: ThemeName;
  font: FontName;
  monoFont: MonoName;
  fontSize: number;
  density: 'comfortable' | 'compact';
  reduceMotion: boolean;
  colorCodedPasswords: boolean;
  autoLockMinutes: number;
  lockOnMinimize: boolean;
  lockOnSystemLock: boolean;
  clipboardClearSeconds: number;
  captureProtection: boolean;
  closeToTray: boolean;
  startWithWindows: boolean;
  startMinimized: boolean;
  backupCount: number;
  backupFolder: string;
  searchSecrets: boolean;
  rememberKeyfile: boolean;
  keyfiles: Record<string, string>;
  generator: GeneratorOptions;
  lastVault?: string;
  recentVaults?: string[];
}

export interface LockoutStatus {
  locked: boolean;
  secondsLeft: number;
  attemptsLeft: number;
  failedSinceSuccess: number;
}

export interface AppInfo {
  config: Partial<AppConfig>;
  defaultVaultPath: string;
  vaultExists: boolean;
  lockout: LockoutStatus;
  helloAvailable: boolean;
  unlocked: boolean;
  quickPin: boolean;
  quickHello: boolean;
  vaultPath: string | null;
}

export interface UnlockResult {
  data: string;
  failedSinceSuccess: number;
  path: string;
}
