import { mount } from 'svelte';
import App from './App.svelte';
import { readReportData } from './lib/data';
import './app.css';

const target = document.getElementById('app');
if (target) {
  mount(App, { target, props: { result: readReportData(document) } });
}
