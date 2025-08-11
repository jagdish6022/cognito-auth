import boto3
import hmac
import hashlib
import base64
import os
import json

REGION = "us-east-2"
CLIENT_ID = os.environ.get("CLIENT_ID", "7simfe4lkj7rnkhq44pcg3j1km")
CLIENT_SECRET = os.environ.get("CLIENT_SECRET", "1i07jg7je2bqqnvbbi4503s00i86g0a4jjq65f8cp5gqsqmaaup")

client = boto3.client("cognito-idp", region_name=REGION)

def get_secret_hash(username):
    message = username + CLIENT_ID
    dig = hmac.new(
        CLIENT_SECRET.encode('utf-8'),
        msg=message.encode('utf-8'),
        digestmod=hashlib.sha256
    ).digest()
    return base64.b64encode(dig).decode()

def lambda_handler(event, context):
    headers = {
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Headers": "*",
        "Access-Control-Allow-Methods": "*"
    }

    try:
        body = json.loads(event.get("body", "{}"))
        username = body.get("username")
        password = body.get("password")
        email = body.get("email")
        new_password = body.get("new_password")
        action = body.get("action", "").lower()

        # 🔐 Handle SignUp
        if action == "signup":
            if not username or not password:
                return {
                    "statusCode": 400,
                    "headers": headers,
                    "body": json.dumps({"error": "Username and password required for sign up"})
                }

            secret_hash = get_secret_hash(username)

            try:
                response = client.sign_up(
                    ClientId=CLIENT_ID,
                    SecretHash=secret_hash,
                    Username=username,
                    Password=password,
                    UserAttributes=[
                        {"Name": "email", "Value": email}
                    ]
                )

                return {
                    "statusCode": 200,
                    "headers": headers,
                    "body": json.dumps({
                        "message": "User signup successful",
                        "userConfirmed": response.get("UserConfirmed", False)
                    })
                }
            except client.exceptions.UsernameExistsException:
                return {
                    "statusCode": 409,
                    "headers": headers,
                    "body": json.dumps({"error": "User already exists"})
                }
            except Exception as e:
                return {
                    "statusCode": 500,
                    "headers": headers,
                    "body": json.dumps({"error": str(e)})
                }

        # 🔐 Handle SignIn
        if not username or not password:
            return {
                "statusCode": 400,
                "headers": headers,
                "body": json.dumps({"error": "Username and password required"})
            }

        secret_hash = get_secret_hash(username)

        response = client.initiate_auth(
            ClientId=CLIENT_ID,
            AuthFlow="USER_PASSWORD_AUTH",
            AuthParameters={
                "USERNAME": username,
                "PASSWORD": password,
                "SECRET_HASH": secret_hash
            }
        )

        if response.get("ChallengeName") == "NEW_PASSWORD_REQUIRED":
            if not new_password:
                return {
                    "statusCode": 401,
                    "headers": headers,
                    "body": json.dumps({
                        "message": "new Password Required"
                    })
                }

            challenge_response = client.respond_to_auth_challenge(
                ClientId=CLIENT_ID,
                ChallengeName="NEW_PASSWORD_REQUIRED",
                Session=response["Session"],
                ChallengeResponses={
                    "USERNAME": username,
                    "NEW_PASSWORD": new_password,
                    "SECRET_HASH": secret_hash
                }
            )

            tokens = challenge_response["AuthenticationResult"]

            return {
                "statusCode": 200,
                "headers": headers,
                "body": json.dumps({
                    "message": "Password updated and login successful",
                    "access_token": tokens["AccessToken"],
                    "id_token": tokens["IdToken"],
                    "refresh_token": tokens["RefreshToken"]
                })
            }

        tokens = response["AuthenticationResult"]

        return {
            "statusCode": 200,
            "headers": headers,
            "body": json.dumps({
                "message": "Login successful",
                "access_token": tokens["AccessToken"],
                "id_token": tokens["IdToken"],
                "refresh_token": tokens["RefreshToken"]
            })
        }

    except client.exceptions.NotAuthorizedException:
        return {
            "statusCode": 401,
            "headers": headers,
            "body": json.dumps({"error": "Invalid username or password"})
        }
    except client.exceptions.UserNotConfirmedException:
        return {
            "statusCode": 403,
            "headers": headers,
            "body": json.dumps({"error": "User not confirmed"})
        }
    except Exception as e:
        return {
            "statusCode": 500,
            "headers": headers,
            "body": json.dumps({"error": str(e)})
        }
