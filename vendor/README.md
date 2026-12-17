# Сторонние WASM-компоненты

Все файлы лежат локально и загружаются только с этого сайта. Наружу код не уходит.

| Компонент | Версия | Лицензия | Источник |
|---|---|---|---|
| web-tree-sitter (`web-tree-sitter.js`, `web-tree-sitter.wasm`) | 0.27.3 | MIT | https://www.npmjs.com/package/web-tree-sitter |
| Грамматики `javascript`, `typescript` (TSX), `python`, `cpp`, `c`, `java`, `php`, `go`, `rust`, `html` | tree-sitter-wasm 2.0.5 | MIT | https://www.npmjs.com/package/tree-sitter-wasm |
| Грамматика C# | @repomix/tree-sitter-wasms 0.1.17 | Unlicense | https://www.npmjs.com/package/@repomix/tree-sitter-wasms |
| Грамматика SQL | @l1xnan/tree-sitter-sql 0.4.7 | MIT | https://www.npmjs.com/package/@l1xnan/tree-sitter-sql |

Текст лицензии web-tree-sitter — в `LICENSE-web-tree-sitter.txt`.

Грамматики грузятся лениво: при проверке кода скачивается только `.wasm` выбранного языка.
