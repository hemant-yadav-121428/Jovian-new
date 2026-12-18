const swig = require("swig");
const nunjucks = require("nunjucks");
const Handlebars = require("handlebars");

// ruleid: jovian.js.template-autoescape-disabled
swig.setDefaults({ autoescape: false });
// ruleid: jovian.js.template-autoescape-disabled
nunjucks.configure("views", { autoescape: false, express: app });
// ruleid: jovian.js.template-autoescape-disabled
const page = Handlebars.compile(source, { noEscape: true });
// ok: jovian.js.template-autoescape-disabled
swig.setDefaults({ autoescape: true });
// ok: jovian.js.template-autoescape-disabled
nunjucks.configure("views", { autoescape: true });
