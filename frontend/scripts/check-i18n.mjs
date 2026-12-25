import fs from 'node:fs'
import path from 'node:path'
import ts from 'typescript'

const visibleAttributes = new Set(['placeholder', 'title', 'aria-label', 'alt', 'label', 'message'])
const ignoredText = new Set(['SecuScan', 'B)'])
const errors = []

function displayedStrings(node) {
  if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) return [node.text]
  if (ts.isParenthesizedExpression(node)) return displayedStrings(node.expression)
  if (ts.isConditionalExpression(node)) return [...displayedStrings(node.whenTrue), ...displayedStrings(node.whenFalse)]
  if (ts.isBinaryExpression(node) && [ts.SyntaxKind.BarBarToken, ts.SyntaxKind.QuestionQuestionToken, ts.SyntaxKind.AmpersandAmpersandToken].includes(node.operatorToken.kind)) {
    return displayedStrings(node.right)
  }
  return []
}

function sourceFiles(directory) {
  return fs.readdirSync(directory, { withFileTypes: true }).flatMap((entry) => {
    const filePath = path.join(directory, entry.name)
    if (entry.isDirectory()) return sourceFiles(filePath)
    return entry.isFile() && filePath.endsWith('.tsx') && !filePath.endsWith('.test.tsx') ? [filePath] : []
  })
}

const files = sourceFiles('src')

for (const filePath of files) {
  const relativePath = path.relative('.', filePath)
  const sourceText = fs.readFileSync(filePath, 'utf8')
  const source = ts.createSourceFile(filePath, sourceText, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX)

  function visit(node) {
    if (ts.isJsxText(node)) {
      const value = node.text.replace(/\s+/g, ' ').trim()
      let parent = node.parent
      while (parent && !ts.isJsxElement(parent) && !ts.isJsxSelfClosingElement(parent)) parent = parent.parent
      const tag = parent?.openingElement?.tagName?.getText(source) ?? parent?.tagName?.getText(source)
      if (value && /[A-Za-z]/.test(value) && !ignoredText.has(value) && tag !== 'code' && tag !== 'pre' && tag !== 'kbd') {
        const { line } = source.getLineAndCharacterOfPosition(node.getStart(source))
        errors.push(`${relativePath}:${line + 1}: hardcoded JSX text: ${value}`)
      }
    }
    if (ts.isJsxAttribute(node) && visibleAttributes.has(node.name.getText(source)) && node.initializer && ts.isStringLiteral(node.initializer)) {
      const { line } = source.getLineAndCharacterOfPosition(node.getStart(source))
      errors.push(`${relativePath}:${line + 1}: hardcoded ${node.name.getText(source)} attribute`)
    }
    if (ts.isJsxExpression(node) && node.expression) {
      const parent = node.parent
      const isVisibleAttribute = ts.isJsxAttribute(parent) && visibleAttributes.has(parent.name.getText(source))
      const isVisibleChild = ts.isJsxElement(parent) || ts.isJsxFragment(parent)
      if (isVisibleAttribute || isVisibleChild) {
        for (const value of displayedStrings(node.expression)) {
          if (!/[A-Za-z]/.test(value) || ignoredText.has(value)) continue
          const { line } = source.getLineAndCharacterOfPosition(node.getStart(source))
          errors.push(`${relativePath}:${line + 1}: hardcoded JSX expression copy: ${value}`)
        }
      }
    }
    ts.forEachChild(node, visit)
  }

  visit(source)
}

if (errors.length) {
  console.error(errors.join('\n'))
  process.exitCode = 1
} else {
  console.log(`i18n hardcoded-string check passed (${files.length} translated UI files)`)
}
