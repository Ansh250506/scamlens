# Deploy ScamLens using only the AWS console (no CLI, no CloudShell)

One Lambda function serves BOTH the website and the API. Uses `scamlens-lambda.zip`.
Services: AWS Lambda (with a Function URL), plus CloudWatch logs created automatically.
Bedrock is not required. With `MODEL_PROVIDER=none` the app runs on its pattern checks only and shows an honest "AI review unavailable" note.

## Steps (about 10 minutes)

1. Console search bar -> **Lambda** -> **Create function**.
   - Choose **Author from scratch**.
   - Function name: `scamlens`
   - Runtime: **Python 3.13** (if not offered, pick the newest Python 3.x listed)
   - Architecture: either works (the code is pure Python)
   - Click **Create function**.
2. **Code** tab -> **Upload from** -> **.zip file** -> choose `scamlens-lambda.zip` -> **Save**.
3. Still on the Code tab, scroll to **Runtime settings** -> **Edit** -> set Handler to `app.lambda_handler` -> Save.
   (The default is `lambda_function.lambda_handler`. This is the step people forget.)
4. **Configuration** tab -> **General configuration** -> **Edit** -> Timeout **30 sec**, Memory **256 MB** -> Save.
5. **Configuration** -> **Environment variables** -> **Edit** -> **Add environment variable**:
   - Key `MODEL_PROVIDER`   Value `none`
   -> Save.
6. **Configuration** -> **Function URL** -> **Create function URL**:
   - Auth type: **NONE**
   - Leave the rest as default -> **Save**.
7. Copy the **Function URL** (looks like `https://xxxxxxxx.lambda-url.us-east-1.on.aws/`) and open it in a browser.
8. On the site, click the four sample buttons: Bank KYC and UPI refund and Job offer should say "Likely a scam", Genuine OTP should not.

## If something fails (send me the exact text)

| Symptom | Likely cause |
|---|---|
| Page says `{"message":"Internal server error"}` | Handler not set to `app.lambda_handler` (step 3) |
| `403 Forbidden` on the URL | Function URL permission missing. Configuration -> Permissions -> Resource-based policy: it should allow `lambda:InvokeFunctionUrl` for principal `*` with auth type NONE. Newer accounts may also need `lambda:InvokeFunction`. I could not verify which one your account needs, so send me the policy text. |
| Timeout after 3 seconds | Timeout not raised (step 4) |
| Any message mentioning account verification | The account is still restricted. Tell me which service and the exact words. |
| Create function refused | Send the exact message |

## Cost guard

With `MODEL_PROVIDER=none` there is no model cost, and Lambda's free tier is large, so a few hundred test requests cost essentially nothing.
Optional: Configuration -> Concurrency -> set reserved concurrency to 2. New accounts sometimes cannot set this (low quota). If it errors, skip it.

## Later, if Bedrock opens up for your account

Change environment variable `MODEL_PROVIDER` to `bedrock`, and attach `bedrock:InvokeModel` permission to the function's execution role (Configuration -> Permissions -> role name -> Add permissions). No code change needed.

## Cleanup after judging

Lambda -> select `scamlens` -> Actions -> Delete.
