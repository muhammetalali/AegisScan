import fs from 'node:fs'
import path from 'node:path'

const root = process.cwd()
const appPath = path.join(root, 'src', 'App.tsx')
const source = fs.readFileSync(appPath, 'utf8')
const failures = []
const checkedImports = []
const scannedSourceFiles = []

for (const match of source.matchAll(/import\('\.\/([^']+)'\)/g)) {
  const relative = match[1]
  const resolved = [path.join(root, 'src', `${relative}.tsx`), path.join(root, 'src', `${relative}.ts`), path.join(root, 'src', `${relative}.jsx`), path.join(root, 'src', `${relative}.js`), path.join(root, 'src', relative, 'index.tsx'), path.join(root, 'src', relative, 'index.ts')].find(fs.existsSync)
  if (!resolved) { failures.push(`Missing lazy route module: ./src/${relative}`); continue }
  const size = fs.statSync(resolved).size
  checkedImports.push({ module: relative, bytes: size })
  if (size < 150) failures.push(`Suspiciously tiny routed module (${size} bytes): ./src/${relative}`)
}
const routePaths = [...source.matchAll(/<Route path="([^"]+)"/g)].map((m) => m[1])
for (const required of ['/dashboard','/scan','/validations/new','/vulnerabilities','/compliance','/digital-twin','/assurance/graph','/reports','/investigation','/wstg','/enterprise-security']) if (!routePaths.includes(required)) failures.push(`Required UI route missing: ${required}`)
if (!routePaths.includes('/')) failures.push('Protected workspace has no canonical root redirect')
const viteConfig = fs.readFileSync(path.join(root, 'vite.config.ts'), 'utf8')
if (!viteConfig.includes("'/ws/':")) failures.push('Vite WebSocket proxy must use the exact /ws/ path prefix so SPA routes such as /wstg are not forwarded')
if (viteConfig.includes("'/ws':")) failures.push('Vite must not proxy the broad /ws prefix; it captures the /wstg page route')
function walk(dir) { for (const entry of fs.readdirSync(dir,{withFileTypes:true})) { if (['node_modules','dist','.git'].includes(entry.name)) continue; const full=path.join(dir,entry.name); if(entry.isDirectory()) walk(full); else if(/\.(ts|tsx)$/.test(entry.name)) scannedSourceFiles.push(full) } }
walk(path.join(root,'src'))
const publicLogin=fs.readFileSync(path.join(root,'src','pages','auth','Login.tsx'),'utf8')
const publicRecovery=fs.readFileSync(path.join(root,'src','pages','auth','ForgotPassword.tsx'),'utf8')
const publicRegister=fs.readFileSync(path.join(root,'src','pages','auth','Register.tsx'),'utf8')
if(!publicLogin.includes('to="/forgot-password"'))failures.push('Sign-in help must link to real account assistance')
if(publicRecovery.includes('Placeholder')||publicRecovery.includes('<form'))failures.push('Unavailable email recovery must not present a fake reset form or placeholder')
if(!publicRecovery.includes('Email password recovery is not enabled'))failures.push('Unavailable email recovery must be accurately disclosed')
if(!publicRecovery.includes('to="/login"'))failures.push('Account assistance must navigate safely back to sign in')
if(publicRegister.includes('to="/terms"')||publicRegister.includes('to="/privacy"'))failures.push('Public registration must not link to unconfigured legal-policy routes')
if(publicRegister.includes('2FA متاح'))failures.push('Public registration must not advertise unverified MFA support')
const validationProgress=fs.readFileSync(path.join(root,'src','pages','validations','ValidationProgress.tsx'),'utf8')
if(validationProgress.includes('handlePauseResume'))failures.push('Validation progress must not advertise unsupported pause/resume controls')
const validationResults=fs.readFileSync(path.join(root,'src','pages','validations','ValidationResults.tsx'),'utf8')
for(const endpoint of ['/attack-paths','/controls'])if(validationResults.includes('`/validations/${id}'+endpoint+'`'))failures.push(`Validation results calls an unsupported endpoint: ${endpoint}`)
if(!validationResults.includes('`/validations/${id}/results`')||!validationResults.includes('`/validations/${id}/findings'))failures.push('Validation results must use the real persisted workspace and findings endpoints')
const assetsPage=fs.readFileSync(path.join(root,'src','pages','assets','Assets.tsx'),'utf8')
if(/apiHelpers\.post(?:<[^>]+>)?\(\s*['"]\/scans\//.test(assetsPage))failures.push('Asset scan action must not bypass governed capability execution')
if(!assetsPage.includes('/scan?project_id='))failures.push('Asset scan action must open the canonical governed scan picker')
if(!assetsPage.includes('window.confirm(t(\'Delete this asset?\'))'))failures.push('Asset delete action must require confirmation')
const scanPagePath=path.join(root,'src','pages','scans','ScanPage.tsx')
const scanPage=fs.readFileSync(scanPagePath,'utf8')
if(!scanPage.includes('apiContractPaths.capabilityPlan'))failures.push('ScanPage must use the server-side governed capability planner')
if(!scanPage.includes('apiContractPaths.capabilityExecute'))failures.push('ScanPage must execute through the governed capability endpoint')
if(/apiHelpers\.post(?:<[^>]+>)?\(\s*['"]\/scans\//.test(scanPage))failures.push('ScanPage must not create raw /scans executions directly')
if(/authorized\s*:\s*true/.test(scanPage))failures.push('ScanPage must not claim client-side authorization authority')
const enterprisePagePath=path.join(root,'src','pages','enterprise','EnterpriseSecurityPlanesPage.tsx')
if(!fs.existsSync(enterprisePagePath))failures.push('Enterprise security planes page is missing')
else{const enterprisePage=fs.readFileSync(enterprisePagePath,'utf8');for(const endpoint of ['/iast/sessions','/burp-mcp/sessions','/provider-approvals/projects/','/crypto-assets/projects/','/crypto-lifecycle/snapshots/','/fair-risk/projects/','/agentic-security/projects/','/attack-replay/projects/'])if(!enterprisePage.includes(endpoint))failures.push(`Enterprise security plane UI missing governed endpoint family: ${endpoint}`);if(!enterprisePage.includes('apiHelpers.post'))failures.push('Enterprise security plane UI must execute through the cookie-auth API helper');if(!enterprisePage.includes('Templates intentionally contain no fabricated evidence'))failures.push('Enterprise security plane UI must explicitly reject synthetic evidence defaults')}
const hardcodedMetricPatterns=[/\bAssets:\s*\d+\b/i,/\bServices:\s*\d+\b/i,/\bRelationships:\s*\d+\b/i,/\bAttack Paths:\s*\d+\b/i,/\bControls:\s*\d+\b/i,/\bFindings:\s*\d+\s*(?:→|->)\s*\d+\b/i,/\bRisk\s+\d+\/100\b/i,/\bRisk\s*Score\s*[:=]\s*\d+(?:\.\d+)?\b/i]
const syntheticOperationalPatterns=[/\.catch\s*\(\s*\(\s*\)\s*=>\s*\[\s*\{\s*metric_type\s*:/i,/uptime_percentage\s*:\s*\d+(?:\.\d+)?/i,/status\s*:\s*['"]healthy['"][^\n}]*response_time_ms\s*:\s*\d+/i]
const stubPatterns=[/coming soon/i,/not implemented/i,/lorem ipsum/i,/mock data/i,/dummy data/i,/placeholder data/i,/backend integration intentionally deferred/i]
const cookieAuthRegressionPatterns=[/(?:localStorage|sessionStorage)\.(?:getItem|setItem|removeItem)\s*\(\s*['"]access_token['"]\s*\)/i,/(?:localStorage|sessionStorage)\.(?:getItem|setItem|removeItem)\s*\(\s*['"]refresh_token['"]\s*\)/i,/[?&](?:access_)?token=/i]
const manualBearerPatterns=[/\bAuthorization\b\s*:\s*[`'"]Bearer\s+/i,/['"]Authorization['"]\s*\]\s*:\s*[`'"]Bearer\s+/i]
for(const file of scannedSourceFiles){const text=fs.readFileSync(file,'utf8');const relative=path.relative(root,file);for(const pattern of cookieAuthRegressionPatterns)if(pattern.test(text))failures.push(`Cookie-only auth regression detected in UI source: ${relative} (${pattern})`);for(const pattern of manualBearerPatterns)if(pattern.test(text))failures.push(`Manual Bearer authorization detected in cookie-auth UI source: ${relative} (${pattern})`);if(file.endsWith(path.join('services','api.ts')))continue;if(/new\s+WebSocket\s*\(/.test(text))failures.push(`Direct WebSocket construction outside api service: ${relative}`);if(/axios\.(get|post|put|patch|delete)\s*\(/.test(text))failures.push(`Direct axios call outside api service: ${relative}`);if(/\bfetch\s*\(\s*['"`]\/(?!\/)/.test(text))failures.push(`Direct relative fetch transport outside api service: ${relative}`);for(const pattern of hardcodedMetricPatterns)if(pattern.test(text))failures.push(`Static security metric detected in UI source: ${relative} (${pattern})`);for(const pattern of syntheticOperationalPatterns)if(pattern.test(text))failures.push(`Synthetic operational telemetry detected in UI source: ${relative} (${pattern})`);for(const pattern of stubPatterns)if(pattern.test(text))failures.push(`Stub/placeholder text detected in UI source: ${relative} (${pattern})`)}
const result={status:failures.length?'failed':'passed',checked_lazy_modules:checkedImports.length,scanned_source_files:scannedSourceFiles.length,protected_routes:routePaths.length,failures};console.log(JSON.stringify(result,null,2));if(failures.length)process.exit(1)
