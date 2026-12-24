# ScamLens

> **Note:** the live deployment is a single AWS Lambda function running pattern checks only, because AWS declined Bedrock access for this account. The Bedrock integration and the SAM template in this repo are tested with mocks and linted, but were never deployed.

Paste a suspicious SMS, WhatsApp message or email. ScamLens returns a verdict (scam / suspicious / likely safe), highlights the exact phrases that triggered it, explains why, and tells the user what to do. It targets scams common in India: fake KYC, UPI refund tricks, task and job scams, courier or "digital arrest" threats, electricity-bill threats, lottery and investment scams.

Built for the AWS Winter League 2026 (AWS Build & Innovation Challenge).

## How it works

```
Browser  ->  CloudFront + S3 (static site)
   |
   +-> API Gateway (HTTP API, throttled)
          -> Lambda (Python 3.13, arm64)
               |- rules.py        deterministic scam signals (offline, unit-tested)
               |- Amazon Bedrock  Converse API, forced tool call = structured JSON
               |- blend           0.55 * model + 0.45 * rules, plus hard floors
               '- DynamoDB        hashed-IP rate limits, daily cap, anonymous counters
```

AWS services: S3, CloudFront, API Gateway, Lambda, **Amazon Bedrock**, DynamoDB, IAM, CloudWatch, Budgets, CloudFormation (SAM).

Design decisions worth explaining in the article:

1. **Hybrid, not a wrapper.** Rules and model run independently. Both scores are returned. If Bedrock fails, the app degrades to rules only and says so. It never returns a fake "safe".
2. **Structured output via tool use.** The Converse API call forces a `report_analysis` tool, so output is schema-shaped instead of free-text JSON. If a model rejects forced tool choice, the code retries with automatic choice.
3. **Prompt-injection safe by construction.** The message is delimited and declared untrusted in the system prompt, and rule floors (for example "asks for your OTP" means at least 70) cannot be talked down by the model. There is a unit test for exactly this.
4. **Privacy.** Message text is never stored or logged. DynamoDB holds only salted-hash IP counters (auto-expiring) and aggregate verdict counts.
5. **Cost control.** Per-IP hourly limit, global daily cap (this is what bounds the Bedrock bill), API throttling, 2000-character input cap, 600 max output tokens, and an AWS Budget email alert.

## Deploy (about 15 minutes)

Prerequisites: AWS CLI v2, AWS SAM CLI, Python 3.13, Node 18+, and `aws sts get-caller-identity` working.

```bash
./deploy.sh you@example.com us-east-1 amazon.nova-lite-v1:0
```

It runs the tests, deploys the stack, uploads the site, invalidates CloudFront, and smoke-tests the API. At the end it prints the website URL. That is the "live website URL" for the submission form.

Confirm the Budgets subscription email AWS sends you.

### Troubleshooting Bedrock

The smoke test prints `degraded: True` and an error name if the model call failed.

| Error name in output | Likely cause | Fix |
|---|---|---|
| `AccessDeniedException` | IAM or Marketplace permissions, or model not available to the account | Open Bedrock console, Playground, try the same model. Check your region supports it. |
| `ResourceNotFoundException` mentioning use case form | Anthropic model, first use | Console, Model catalog, select the Anthropic model, submit use-case form (one time) |
| `ValidationException` about the model ID | Model needs an inference profile in your region | Use the profile ID (for example `us.amazon.nova-lite-v1:0`) as the third argument to `deploy.sh` |
| `ThrottlingException` | Account quota | Wait, or lower traffic |

Check your Nova model is available in the console Playground **before** deploying. Region and model availability vary and I could not verify them from here.

## Evaluate (this produces the numbers for your article)

Dataset: `eval/dataset.jsonl`, 48 labelled messages (28 scam, 20 legitimate) in English, Hindi, Gujarati and Hinglish. **Split: 24 dev, 24 test.** The rules were tuned on dev only. Test was run once before tuning stopped, then re-run after fixing a URL-parsing bug (which is the only change that touched test results, and is disclosed below).

```bash
python3 eval/run_eval.py --mode rules --split dev            # offline
python3 eval/run_eval.py --mode rules --split test           # offline
python3 eval/run_eval.py --mode api --url <ApiUrl> --split test --out eval/results_test.json
```

`--mode api` reports **rules only, model only and hybrid** side by side, plus every miss and false alarm.

Results measured so far (rules only, no AWS needed):

| Split | Strict recall (scam only) | Lenient recall (scam + suspicious) | False alarms |
|---|---|---|---|
| dev (tuned on) | 29% | 100% | 0 of 10 |
| **test (held out)** | **50%** | **71%** | **0 of 10** |

**Read this honestly.** The dev 100% is overfit by construction and means nothing. The test-split number is the real one, and only 24 messages means roughly plus or minus 15 points of noise. The model-only and hybrid numbers have **not been measured**, because that needs a deployed Bedrock endpoint. Run `--mode api` and report whatever comes out. Do not hand-pick results. The known rules-only misses are in the test output (OTP phishing without a keyword, shortened prize links, lottery messages with a WhatsApp contact), and these are exactly where the model is supposed to help. If it does not, say so.

Disclosure for the article: after the first test run (strict recall 43%), a URL regex bug was fixed (shortener links without `http` were not detected). Strict recall rose to 50%. No rule weights were changed after seeing test data.

## Tests

```bash
python3 -I -m unittest discover -s tests   # 38 backend tests (Bedrock mocked)
node tests/test_frontend.js                # 9 frontend helper tests
cfn-lint template.yaml                     # template is lint-clean
```

## Limits and honest caveats

- It is a screening aid, not a verdict. It will miss novel scams and will occasionally flag legitimate promotional messages. The UI says so.
- The dataset is small and hand-written. It is not a benchmark.
- It analyses text only. No image or QR decoding, no live URL reputation lookup (a natural next step: check links against a threat feed).
- Gujarati and Hindi quality depends on the model you pick. Test it before claiming it.
- CORS is `*` for convenience. Restrict `AllowOrigins` to your CloudFront domain after deploy if you keep it running.

## Cleanup (avoid surprise bills after judging)

```bash
aws cloudformation delete-stack --stack-name scamlens --region us-east-1
```

You may need to empty the S3 bucket first.
