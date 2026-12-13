# LinkedIn post draft (edit before posting)

🔐 Task 3 complete: API Security Risk Analysis | Future Interns Cyber Security Internship

For this task I didn't just test a public demo API, I built my own small e-commerce API (ShopNest), deliberately gave it 9 real-world security flaws from the OWASP API Security Top 10, wrote an automated test suite to prove each one, then fixed every single one and re-ran the tests to confirm it.

🛠️ What I found (and fixed):
🔴 Broken Object Level Authorization — one customer could read another customer's order and card digits just by changing an ID in the URL
🔴 Broken Authentication — login responses leaked which emails were registered, and tokens never expired
🔴 Excessive Data Exposure — the "my profile" endpoint returned password hashes and internal notes
🔴 Mass Assignment — a customer could grant themselves admin by adding "role": "admin" to a profile update
🔴 Broken Function-Level Authorization — the admin user-list endpoint had no admin check at all
🔴 No Rate Limiting — the API accepted unlimited requests with no throttling
🔴 Injection — a single quote in a search box changed the SQL query
🔴 Security Misconfiguration — CORS reflected any origin, and the server leaked framework/version details
🔴 Zombie API — an old, unauthenticated v0 endpoint was still live

📊 Result: 9 of 9 findings confirmed before the fix, 0 of 9 after.

💡 Biggest lesson: most of these aren't exotic attacks, they're missing checks: no ownership check, no admin check, no field allow-list, no rate limit. The fix for each one is usually a few lines of code, the hard part is remembering to add them before shipping.

📄 Deliverables on GitHub: the vulnerable + secured API source, an automated test suite, a Postman collection, before/after evidence for all 9 findings, and a full risk-analysis report with business impact and remediation steps.
🔗 https://github.com/prabhavkumargarg-arch/FUTURE_CS_03

Thanks @Future Interns, final task of the internship done! 🚀

#futureinterns #cybersecurity #apisecurity #owasp #python #appsec #infosec #learninginpublic
