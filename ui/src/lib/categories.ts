// The categories a record can have (spec 11 §6, D-072), in their order of precedence, with fixed
// colors: the eight telling categories take the eight hues of a palette checked for color-vision
// deficiencies in both modes (adjacent pairs, as stacked), and the four quiet ones take grays.
// Color always comes with the label: no chart or table tells categories apart by color alone.

export interface Category {
  key: string;
  label: string;
  about: string;
  light: string;
  dark: string;
}

export const CATEGORIES: Category[] = [
  {
    key: 'malware',
    label: 'Malware',
    about: 'Botnet droppers and known malware traffic',
    light: '#ec4647',
    dark: '#eb6263',
  },
  {
    key: 'exploit',
    label: 'Exploit',
    about: 'Attempts to exploit a vulnerability',
    light: '#257de0',
    dark: '#338ced',
  },
  {
    key: 'credential',
    label: 'Credential',
    about: 'Logins tried: brute force and default passwords',
    light: '#f47230',
    dark: '#e76624',
  },
  {
    key: 'proxy-abuse',
    label: 'Proxy abuse',
    about: 'Attempts to use the sensor as a proxy or relay',
    light: '#00b894',
    dark: '#00a888',
  },
  {
    key: 'amplification-probe',
    label: 'Amplification probe',
    about: 'UDP requests that would make a reflector answer large',
    light: '#f2a600',
    dark: '#d28e05',
  },
  {
    key: 'recon',
    label: 'Recon',
    about: 'Probes for files, panels, and versions',
    light: '#ee7fac',
    dark: '#e24d8b',
  },
  {
    key: 'research-scan',
    label: 'Research scan',
    about: 'Known research and search scanners',
    light: '#008a17',
    dark: '#0aac23',
  },
  {
    key: 'crawler',
    label: 'Crawler',
    about: 'Web crawlers and AI agents',
    light: '#6a4ce2',
    dark: '#9887ef',
  },
  {
    key: 'misdirected',
    label: 'Misdirected',
    about: 'Traffic meant for some other host',
    light: '#5f6670',
    dark: '#a3aab4',
  },
  { key: 'benign', label: 'Benign', about: 'Harmless requests', light: '#8b929c', dark: '#7d848e' },
  {
    key: 'scan-only',
    label: 'Scan only',
    about: 'Connections that sent nothing',
    light: '#b2b8c0',
    dark: '#5c636d',
  },
  {
    key: 'unknown',
    label: 'Unknown',
    about: 'Data nothing recognized',
    light: '#3f454d',
    dark: '#c6ccd4',
  },
];

const BY_KEY = new Map(CATEGORIES.map((c) => [c.key, c]));

/** The category's description, or one made from its key for a category this UI doesn't know. */
export function category(key: string): Category {
  return (
    BY_KEY.get(key) ?? {
      key,
      label: key,
      about: '',
      light: '#8b929c',
      dark: '#7d848e',
    }
  );
}

/** Where a category sorts: precedence order, unknown keys last. */
export function categoryRank(key: string): number {
  const i = CATEGORIES.findIndex((c) => c.key === key);
  return i < 0 ? CATEGORIES.length : i;
}

/** Severities, most serious first. */
export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];

/** The categories that mean someone tried something: exploits and malware. */
export const ATTACKS = ['malware', 'exploit'];
