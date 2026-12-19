// Builds src/lib/world.json, the world map's country shapes, from Natural Earth's 1:110m
// countries (public domain; spec 12 §5, D-022):
//   node scripts/world.mjs ne_110m_admin_0_countries.geojson
// The download is checked like any outside data: only numbers, short names, and two-letter codes
// pass. Coordinates are rounded to a tenth of a degree, which the 1:110m scale doesn't go beyond.
import { readFileSync, writeFileSync } from 'node:fs';

const [input] = process.argv.slice(2);
if (!input) {
    console.error('usage: node scripts/world.mjs <ne_110m_admin_0_countries.geojson>');
    process.exit(2);
}
const source = JSON.parse(readFileSync(input, 'utf8'));
if (source?.type !== 'FeatureCollection' || !Array.isArray(source.features)) {
    throw new Error('not a GeoJSON feature collection');
}

const round = (n) => {
    if (typeof n !== 'number' || !Number.isFinite(n) || Math.abs(n) > 180) {
        throw new Error('bad coordinate');
    }
    return Math.round(n * 10) / 10;
};
const ring = (points) => {
    const out = [];
    for (const point of points) {
        if (!Array.isArray(point) || point.length < 2) throw new Error('bad point');
        const p = [round(point[0]), round(point[1])];
        const last = out[out.length - 1];
        if (!last || last[0] !== p[0] || last[1] !== p[1]) out.push(p);
    }
    return out.length >= 4 ? out : null;
};
const polygon = (rings) => {
    const out = rings.map(ring).filter(Boolean);
    return out.length > 0 ? out : null;
};
const text = (value) =>
    typeof value === 'string' && value.length <= 60 && /^[\p{L}\p{M} .,'()-]+$/u.test(value)
        ? value
        : null;

const features = [];
const names = {};
for (const f of source.features) {
    const p = f?.properties ?? {};
    const iso = [p.ISO_A2_EH, p.ISO_A2].find((c) => typeof c === 'string' && /^[A-Z]{2}$/.test(c));
    const a3 = typeof p.ADM0_A3 === 'string' && /^[A-Z]{3}$/.test(p.ADM0_A3) ? p.ADM0_A3 : null;
    const code = iso ?? a3;
    const name = text(p.NAME);
    if (!code || !name) continue;
    const g = f.geometry;
    let geometry;
    if (g?.type === 'Polygon') {
        const c = polygon(g.coordinates);
        geometry = c && { type: 'Polygon', coordinates: c };
    } else if (g?.type === 'MultiPolygon') {
        const c = g.coordinates.map(polygon).filter(Boolean);
        geometry = c.length > 0 && { type: 'MultiPolygon', coordinates: c };
    }
    if (!geometry) continue;
    features.push({ type: 'Feature', properties: { name: code }, geometry });
    names[code] = name;
}
features.sort((a, b) => a.properties.name.localeCompare(b.properties.name));
const out = {
    source: 'Natural Earth 1:110m Admin 0 – Countries, version 5.1.2 (public domain)',
    names: Object.fromEntries(Object.entries(names).sort()),
    shapes: { type: 'FeatureCollection', features },
};
writeFileSync(new URL('../src/lib/world.json', import.meta.url), JSON.stringify(out) + '\n');
console.log(`${features.length} countries`);
