from pathlib import Path
from typing import Any, Dict, List, Optional
import re


class CodeParser:
    """
    A lightweight multi-language code parser that extracts metadata, imports,
    functions and classes from source files. This is not a full AST parser —
    it uses heuristics and regular expressions to provide useful summaries for
    many common languages.

    Supported languages (by extension):
      .py  -> Python
      .js  -> JavaScript
      .ts  -> TypeScript
      .java-> Java
      .cpp -> C++
      .c   -> C
      .cs  -> C#
      .go  -> Go
      .rb  -> Ruby
      .php -> PHP
      .rs  -> Rust
      .swift -> Swift
      .kt  -> Kotlin
      .scala -> Scala

    The parser returns a dictionary with keys:
      language, file_type, content, size, line_count, metadata, imports,
      functions, classes
    """

    def __init__(self):
        # mapping from file extension to a human friendly language name
        self.language_extensions = {
            '.py': 'Python',
            '.js': 'JavaScript',
            '.ts': 'TypeScript',
            '.java': 'Java',
            '.cpp': 'C++',
            '.cc': 'C++',
            '.cxx': 'C++',
            '.c': 'C',
            '.h': 'C',
            '.hpp': 'C++',
            '.cs': 'C#',
            '.go': 'Go',
            '.rb': 'Ruby',
            '.php': 'PHP',
            '.rs': 'Rust',
            '.swift': 'Swift',
            '.kt': 'Kotlin',
            '.kts': 'Kotlin',
            '.scala': 'Scala'
        }

        # generic regex patterns used throughout
        self._re_function_patterns = {
            'Python': re.compile(r'^\s*(async\s+def|def)\s+([A-Za-z_][A-Za-z0-9_]*)\s*\('),
            'JavaScript': re.compile(r'^\s*(?:async\s+)?function\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\('),
            'TypeScript': re.compile(r'^\s*(?:export\s+)?(?:async\s+)?function\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\('),
            # arrow functions and assigned function expressions
            'JS_ARROW': re.compile(r'^\s*(?:const|let|var|export)?\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:async\s+)?\(?.*\)?\s*=>'),
            'Java': re.compile(r'^\s*(?:public|protected|private|static|final|synchronized|\s)*\s*([A-Za-z_$][A-Za-z0-9_$<>\[\]]*)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\('),
            'C': re.compile(r'^\s*([A-Za-z_][A-Za-z0-9_\s\*]+)\s+([A-Za-z_][A-Za-z0-9_]*)\s*\('),
            'C++': re.compile(r'^\s*([A-Za-z_][A-Za-z0-9_:<>\s\*]+)\s+([A-Za-z_][A-Za-z0-9_:~]*)\s*\('),
            'Go': re.compile(r'^\s*func\s+(?:\([^)]+\)\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*\('),
            'Rust': re.compile(r'^\s*fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*\('),
            'Swift': re.compile(r'^\s*func\s+([A-Za-z_][A-Za-z0-9_]*)\s*\('),
            'Kotlin': re.compile(r'^\s*(?:fun)\s+([A-Za-z_][A-Za-z0-9_]*)\s*\('),
            'Scala': re.compile(r'^\s*(?:def)\s+([A-Za-z_][A-Za-z0-9_]*)(?:\s*\:|\s*\(|\s*=)')
        }

        self._re_class_patterns = {
            'Python': re.compile(r'^\s*class\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:\(|:)'),
            'Java': re.compile(r'^\s*(?:public|private|protected|static|final|abstract|sealed|native|synchronized|\s)*class\s+([A-Za-z_][A-Za-z0-9_]*)'),
            'C++': re.compile(r'^\s*class\s+([A-Za-z_][A-Za-z0-9_]*)'),
            'C#': re.compile(r'^\s*(?:public|private|protected|internal|sealed|abstract|static|partial|\s)*class\s+([A-Za-z_][A-Za-z0-9_]*)'),
            'JavaScript': re.compile(r'^\s*class\s+([A-Za-z_$][A-Za-z0-9_$]*)'),
            'TypeScript': re.compile(r'^\s*class\s+([A-Za-z_$][A-Za-z0-9_$]*)'),
            'Go': re.compile(r'^\s*type\s+([A-Za-z_][A-Za-z0-9_]*)\s+struct'),
            'Rust': re.compile(r'^\s*struct\s+([A-Za-z_][A-Za-z0-9_]*)'),
            'Swift': re.compile(r'^\s*class\s+([A-Za-z_][A-Za-z0-9_]*)'),
            'Kotlin': re.compile(r'^\s*class\s+([A-Za-z_][A-Za-z0-9_]*)'),
            'Scala': re.compile(r'^\s*class\s+([A-Za-z_][A-Za-z0-9_]*)')
        }

        # comment token heuristics per language
        self._comment_patterns = {
            'Python': {'single': ['#'], 'multi_open': ['"""', "'''"], 'multi_close': ['"""', "'''"]},
            'JavaScript': {'single': ['//'], 'multi_open': ['/*'], 'multi_close': ['*/']},
            'TypeScript': {'single': ['//'], 'multi_open': ['/*'], 'multi_close': ['*/']},
            'Java': {'single': ['//'], 'multi_open': ['/*'], 'multi_close': ['*/']},
            'C++': {'single': ['//'], 'multi_open': ['/*'], 'multi_close': ['*/']},
            'C': {'single': ['//'], 'multi_open': ['/*'], 'multi_close': ['*/']},
            'C#': {'single': ['//', '///'], 'multi_open': ['/*'], 'multi_close': ['*/']},
            'Ruby': {'single': ['#'], 'multi_open': ['=begin'], 'multi_close': ['=end']},
            'PHP': {'single': ['//', '#'], 'multi_open': ['/*'], 'multi_close': ['*/']},
            'Go': {'single': ['//'], 'multi_open': ['/*'], 'multi_close': ['*/']},
            'Rust': {'single': ['//', '///'], 'multi_open': ['/*'], 'multi_close': ['*/']},
            'Swift': {'single': ['//'], 'multi_open': ['/*'], 'multi_close': ['*/']},
            'Kotlin': {'single': ['//'], 'multi_open': ['/*'], 'multi_close': ['*/']},
            'Scala': {'single': ['//'], 'multi_open': ['/*'], 'multi_close': ['*/']}
        }

    def parse(self, content: str, filename: str) -> Dict[str, Any]:
        file_ext = Path(filename).suffix.lower()
        language = self.language_extensions.get(file_ext, 'Unknown')

        return {
            'language': language,
            'file_type': file_ext,
            'content': content,
            'size': len(content),
            'line_count': content.count('\n') + 1 if content else 0,
            'metadata': self._extract_metadata(content, language),
            'imports': self._extract_imports(content, language),
            'functions': self._extract_functions(content, language),
            'classes': self._extract_classes(content, language)
        }

    def _extract_metadata(self, content: str, language: str) -> Dict[str, Any]:
        metadata = {
            'has_documentation': False,
            'comment_lines': 0,
            'todo_count': 0,
            'first_docstring': None
        }

        patterns = self._comment_patterns.get(language)
        if not patterns:
            return metadata

        lines = content.split('\n')
        in_multi = False
        multi_end = None

        for i, raw in enumerate(lines):
            line = raw.rstrip('\r')
            stripped = line.strip()

            # check opening of multiline
            if not in_multi:
                for token in patterns.get('multi_open', []) or []:
                    if token and token in stripped:
                        in_multi = True
                        # figure out which close token to expect
                        # naive: match by index
                        idx = patterns['multi_open'].index(token)
                        multi_end = patterns['multi_close'][idx] if idx < len(patterns['multi_close']) else token
                        metadata['has_documentation'] = True
                        metadata['comment_lines'] += 1
                        if metadata['first_docstring'] is None:
                            metadata['first_docstring'] = stripped
                        break

            # count lines inside a multiline comment
            elif in_multi:
                metadata['comment_lines'] += 1
                if multi_end and multi_end in stripped:
                    in_multi = False
                    multi_end = None
                continue

            # single line comment count
            if any(stripped.startswith(t) for t in patterns.get('single', [])):
                metadata['comment_lines'] += 1
                if 'todo' in stripped.lower():
                    metadata['todo_count'] += 1
                if metadata['first_docstring'] is None and len(stripped) > 0:
                    metadata['first_docstring'] = stripped

            # inline TODOs
            if 'todo' in stripped.lower() and not any(stripped.startswith(t) for t in patterns.get('single', [])):
                # detect TODO in code line
                if 'todo' in stripped.lower():
                    metadata['todo_count'] += 1

        return metadata

    def _extract_imports(self, content: str, language: str) -> List[str]:
        imports: List[str] = []
        lines = content.split('\n')

        if language == 'Python':
            for line in lines:
                s = line.strip()
                if s.startswith('import ') or s.startswith('from '):
                    imports.append(s)

        elif language in ('JavaScript', 'TypeScript'):
            for line in lines:
                s = line.strip()
                # import ... from 'x' ; import 'x'; const x = require('x')
                if s.startswith('import ') or s.startswith('export ') and ' from ' in s or s.startswith('const ') or 'require(' in s:
                    imports.append(s)

        elif language == 'Java':
            for line in lines:
                s = line.strip()
                if s.startswith('import '):
                    imports.append(s)

        elif language in ('C', 'C++', 'C#'):
            for line in lines:
                s = line.strip()
                if s.startswith('#include') or s.startswith('using ') or s.startswith('using\n'):
                    imports.append(s)

        elif language == 'Go':
            # go import blocks or single imports
            m = re.findall(r'^\s*import\s*(?:\((.*?)\)|"([^"]+)")', content, re.S | re.M)
            if m:
                # m contains tuples; we'll do a simpler approach
                imports.extend([line.strip() for line in re.findall(r'import\s+"([^"]+)"', content)])
                # also named imports inside import ( ... )
                block = re.search(r'import\s*\((.*?)\)', content, re.S)
                if block:
                    for imp in block.group(1).split('\n'):
                        imp_s = imp.strip()
                        if imp_s:
                            imports.append(imp_s)

        elif language == 'PHP':
            for line in lines:
                s = line.strip()
                if s.startswith('use ') or s.startswith('require') or s.startswith('include'):
                    imports.append(s)

        elif language == 'Rust':
            for line in lines:
                s = line.strip()
                if s.startswith('use ') or s.startswith('extern crate'):
                    imports.append(s)

        elif language in ('Swift', 'Kotlin', 'Scala'):
            for line in lines:
                s = line.strip()
                if s.startswith('import '):
                    imports.append(s)

        return imports

    def _extract_functions(self, content: str, language: str) -> List[Dict[str, Any]]:
        functions: List[Dict[str, Any]] = []
        lines = content.split('\n')

        if language == 'Python':
            for i, raw in enumerate(lines):
                m = self._re_function_patterns['Python'].match(raw)
                if m:
                    async_flag = raw.strip().startswith('async')
                    name = m.group(2)
                    functions.append({'name': name, 'line': i + 1, 'async': async_flag})

        elif language in ('JavaScript', 'TypeScript'):
            for i, raw in enumerate(lines):
                r = raw.rstrip('\r')
                m1 = self._re_function_patterns['JavaScript'].match(r)
                m2 = self._re_function_patterns.get('JS_ARROW').match(r)
                if m1:
                    name = m1.group(1)
                    async_flag = 'async' in r
                    functions.append({'name': name, 'line': i + 1, 'async': async_flag})
                elif m2:
                    name = m2.group(1)
                    async_flag = 'async' in r
                    functions.append({'name': name, 'line': i + 1, 'async': async_flag})

        elif language == 'Java':
            for i, raw in enumerate(lines):
                m = self._re_function_patterns['Java'].match(raw)
                if m:
                    # group 2 is method name when pattern matches return-type name
                    name = m.group(2)
                    functions.append({'name': name, 'line': i + 1, 'async': False})

        elif language in ('C++', 'C'):
            for i, raw in enumerate(lines):
                m = self._re_function_patterns.get('C++').match(raw) if language == 'C++' else self._re_function_patterns.get('C').match(raw)
                if m:
                    # last capture is function name in these patterns
                    name = m.group(2) if m.lastindex and m.lastindex >= 2 else m.group(1)
                    functions.append({'name': name, 'line': i + 1, 'async': False})

        elif language == 'Go':
            for i, raw in enumerate(lines):
                m = self._re_function_patterns['Go'].match(raw)
                if m:
                    name = m.group(1)
                    functions.append({'name': name, 'line': i + 1, 'async': False})

        elif language == 'Rust':
            for i, raw in enumerate(lines):
                m = self._re_function_patterns['Rust'].match(raw)
                if m:
                    name = m.group(1)
                    functions.append({'name': name, 'line': i + 1, 'async': False})

        elif language == 'Swift':
            for i, raw in enumerate(lines):
                m = self._re_function_patterns['Swift'].match(raw)
                if m:
                    functions.append({'name': m.group(1), 'line': i + 1, 'async': False})

        elif language == 'Kotlin':
            for i, raw in enumerate(lines):
                m = self._re_function_patterns['Kotlin'].match(raw)
                if m:
                    functions.append({'name': m.group(1), 'line': i + 1, 'async': False})

        elif language == 'Scala':
            for i, raw in enumerate(lines):
                m = self._re_function_patterns['Scala'].match(raw)
                if m:
                    functions.append({'name': m.group(1), 'line': i + 1, 'async': False})

        elif language == 'PHP':
            for i, raw in enumerate(lines):
                r = raw.strip()
                if r.startswith('function '):
                    name = r.split('function ')[1].split('(')[0].strip()
                    functions.append({'name': name, 'line': i + 1, 'async': False})

        elif language == 'C#':
            for i, raw in enumerate(lines):
                # crude: look for typical method signatures
                m = re.match(r'^\s*(?:public|private|protected|internal|static|async|virtual|override|sealed|extern|unsafe|new|\s)+\s*[A-Za-z0-9_<>\[\]]+\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(', raw)
                if m:
                    functions.append({'name': m.group(1), 'line': i + 1, 'async': 'async' in raw})

        return functions

    def _extract_classes(self, content: str, language: str) -> List[Dict[str, Any]]:
        classes: List[Dict[str, Any]] = []
        lines = content.split('\n')

        patterns = self._re_class_patterns
        for i, raw in enumerate(lines):
            for lang, pat in patterns.items():
                # Only check patterns relevant for this language (or do all for generic extraction)
                if lang != language and lang not in (language, "C++", "JavaScript"):
                    # allow some cross-language checks for broader coverage but prefer language-specific
                    continue
                m = pat.match(raw)
                if m:
                    classes.append({'name': m.group(1), 'line': i + 1})
                    break

        return classes

