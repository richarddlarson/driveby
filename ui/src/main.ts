import { mount } from 'svelte';
import App from './App.svelte';
import IndexPage from './IndexPage.svelte';
import { readPage } from './lib/data';
import './app.css';

const target = document.getElementById('app');
if (target) {
  const page = readPage(document);
  if (page.ok && page.page === 'index') {
    mount(IndexPage, { target, props: { data: page.data } });
  } else {
    mount(App, {
      target,
      props: { result: page.ok ? { ok: true, data: page.data } : page },
    });
  }
}
