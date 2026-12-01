# AI Search measurement protocol

Use this protocol for a benchmark or an access-dependent visibility diagnostic. It does not
require paid trackers, live analytics access or expansion into sales analytics. Keep the existing
normalized schemas and privacy rules; extra review annotations belong in working evidence,
not new engine fields. Follow [content diagnostics](content-diagnostics.md) for intake and
[Google measurement rules](google-search.md) for GSC reports.

## Repeated answers and comparable conditions

Freeze the prompt set, tested surfaces and repetition plan before collection. For a small manual
pilot, use three fresh-session trials per prompt and surface as a practical starting point, not
a statistically validated sample size. State any smaller coverage and its reason. Increase trials
only when variability and the decision justify the cost; do not stop after a favorable answer.
Use one separate diagnostic run per repeat, preserving every attempt and timestamp. A failed or
unavailable attempt is missing coverage, not a negative answer; report retries explicitly.

Record product, known model, interface, search mode, language, market, account category and reset
method. Also record whether memory, conversation-history reference, custom instructions and
project/workspace context were enabled, disabled, unavailable or unknown. Use fresh sessions and
remove controllable prior context. A new chat or private browser window alone does not establish
absence of personalization. Check current product controls when needed; do not claim a temporary
chat disables every source of context. Do not record account identifiers or private instructions.
Unknown conditions limit comparability; do not invent a neutral setup.

Keep API and consumer UI observations separate. Preserve the existing known-model and compatible-
setup requirements for numerical deltas. Three repeats with an unknown model remain dated samples,
not a controlled before/after experiment.

## Metrics and interpretation

For each comparable surface and period, report the frozen prompt count, planned attempts,
completed attempts, measurable denominators and missing coverage. Use the engine's separate
mention and citation eligibility rules; never count missing, truncated or ungrounded answers
as measured absence. Report numerators alongside percentages.

- Mention rate: eligible answers mentioning the brand / mention-measurable answers.
- Domain citation rate: eligible answers linking to the audited domain / citation-measurable
  answers. Deduplicate the domain within an answer; keep cited URLs as separate evidence.
- Prompt coverage: distinct prompts actually measured / prompts in the frozen pack. Do not
  confuse this with answer-level mention rate or market-wide share of voice.

Show variability across repeated runs (for example, each run's numerator/denominator and the
observed range). A pooled answer rate describes this sample only; repeated answers are not
independent users or representative demand. Do not present the range as a confidence interval.
If using share of voice, define the competitor set, counting unit and denominator explicitly;
never relabel mention rate as market share. Do not pool incompatible surfaces or conditions.

Review mention and recommendation separately. Record a bounded supporting excerpt and one of:
not mentioned, mentioned without endorsement, recommended, discouraged, mixed/conditional, or
unknown. An ordered list alone is not endorsement. Define any recommendation-rate denominator
(all stance-measurable answers or only mentioned answers) and keep it stable. Record associated
attributes and their factual accuracy separately from recommendation stance; favorable wording
can still be inaccurate. These are reviewer annotations, not new automated engine metrics.

A brand citation does not prove a live page fetch during the answer, and a mention without a
link is not a domain citation. Preserve the distinction between linked sources and observed
retrieval. Neither a benchmark change nor an increase in branded searches establishes causation.

## Bot access evidence

Use approved log exports only when available. Prefer aggregate counts by verified bot category,
public URL, time window and HTTP status, including 403/429; avoid retaining raw IPs, cookies,
identifiers or sensitive query strings. A claimed User-Agent alone is unverified. Where the
provider publishes a verification method, use its current official instructions and IP ranges
or DNS checks as applicable; otherwise label identity unverified.

Separate search crawling, user-triggered fetching and training. Record log coverage and CDN/WAF
versus origin visibility: an origin-only log may omit cached edge responses. Missing observations
do not establish that a bot never accessed the site. Repeated successful fetches prove observed
access, not indexing, selection as an authoritative source, citation or recommendation. Do not
rank AI visibility from crawl frequency or describe logs as proof of answer inclusion.

## Aggregate AI referral traffic

Use only approved aggregate visits/sessions under the existing visibility-only intake contract.
Record the analytics property, date window, timezone, source/medium rules, classification version
and known coverage limitations. Maintain a dated list of confirmed AI referral hostnames; match
exact hosts or explicitly allowed subdomains, not arbitrary substrings. Keep ambiguous sources
unclassified. Preserve the original source breakdown so changes to grouping can be explained.
A custom channel group may implement these rules, but this audit does not authorize account changes.

AI referral sessions represent attributable clicks, not all AI exposure. Referrers can be absent
or stripped; do not reclassify Direct traffic as AI. Branded-search changes are contextual signals
with possible alternative causes, not estimates of hidden AI traffic. Keep Google Search traffic
and its documented AI reporting separate from assistant referral sessions.

Do not import conversions, leads, revenue, CRM records, customer IDs or user-level events. Missing
analytics or logs do not block the public audit and must not be reported as zero visibility.

## Google Search generative AI exports (verified 2026-12-01)

Use the first-party Search report for clicks and impressions, distinct from sampled AI
answers and GA4 referrals. Follow [Google measurement rules](google-search.md) for
normalization and CTR derived from matching count totals. Never average row CTRs, combine
Web and AI totals, infer query/position metrics, or treat unavailable exports as zero.
Compare equivalent windows; CTR absolute changes use percentage points.
Source: https://support.google.com/webmasters/answer/16984139
