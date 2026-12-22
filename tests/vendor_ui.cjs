const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
class Node {
  constructor(tag, text = '') { this.tag = tag; this.text = text; this.parts = []; }
  append(...parts) { this.parts.push(...parts); }
  setAttribute() {}
  addEventListener() {}
  replaceChildren(...parts) { this.parts = parts; }
  allText() { return this.text + this.parts.map(p => p.allText()).join(' '); }
}
const host = new Node('section');
const ctx = vm.createContext({
  navigator: {languages: ['ru']},
  document: {createElement: tag => new Node(tag), createTextNode: s => new Node('#text', s)},
  Node, $: () => host, appSettings: {}, window: {},
});
vm.runInContext(fs.readFileSync('static/i18n.js', 'utf8'), ctx);
const forms = fs.readFileSync('static/ui-forms.js', 'utf8');
vm.runInContext(forms.slice(forms.indexOf('function uiElement('), forms.indexOf('function iconNode(')), ctx);
vm.runInContext(fs.readFileSync('static/view-vendor-tokens.js', 'utf8'), ctx);
const langs = vm.runInContext('Object.keys(STRINGS)', ctx);
for (const lang of langs) {
  const keys = vm.runInContext(`Object.keys(STRINGS[${JSON.stringify(lang)}]).filter(k => k.startsWith('vendor.'))`, ctx);
  assert.equal(keys.length, 10);
}
vm.runInContext(`vendorInventory = {busy: false, modules: [
  {id:'rutoken-ecp', status:'ok', library:'2.23', cryptoki:'2.40', tokens:[
     {model:'<img src=x>', firmware:'1.2', serial:'DEMO', mechanisms:['0x00000001'], certificates:{items:[], unreadable:0}}
  ]},
  {id:'jacarta', status:'not_found'}
]}; renderVendorTokenCard();`, ctx);
assert.match(host.allText(), /Рутокен/);
assert.match(host.allText(), /<img src=x>/); // untrusted string stays text
assert.match(host.allText(), /Библиотека не найдена/);
assert.ok(host.parts.length > 3);
console.log('Vendor inventory view and 12-language strings passed');
