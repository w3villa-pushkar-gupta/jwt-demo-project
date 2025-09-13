using System.IO;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text;
using Microsoft.IdentityModel.Tokens;
using System.Text.Json;

class Program
{
    // Simple logger that writes to both Console and a StreamWriter (file)
    static StreamWriter logWriter;

    static void Main()
    {
        // Pick output path (Desktop by default)
        string desktop = Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);
        string outputPath = Path.Combine(desktop, "jwt_demo_output.txt");

        // Open file (overwrite existing)
        logWriter = new StreamWriter(outputPath, false, Encoding.UTF8) { AutoFlush = true };

        try
        {
            Log("=== JWT Demo — started at " + DateTime.Now.ToString("u") + " ===\n");

            // Secret key (in production use a long random key & keep it secret)
            var secret = "supersecretkey123_supersecretkey123"; // lengthy is better
            var keyBytes = Encoding.UTF8.GetBytes(secret);
            var signingKey = new SymmetricSecurityKey(keyBytes);

            // 1) Create a JWT (HS256)
            var handler = new JwtSecurityTokenHandler();
            var descriptor = new SecurityTokenDescriptor
            {
                Subject = new ClaimsIdentity(new[]
                {
                    new Claim("sub", "user-42"),
                    new Claim("name", "Alice Example"),
                    new Claim("role", "admin") // make admin for the first token
                }),
                Expires = DateTime.UtcNow.AddHours(1),
                SigningCredentials = new SigningCredentials(signingKey, SecurityAlgorithms.HmacSha256Signature)
            };

            var token = handler.CreateToken(descriptor);
            var tokenString = handler.WriteToken(token);
            Log("Generated JWT:\n" + tokenString + "\n");

            // 2) Decode header & payload WITHOUT verification (safe to inspect)
            Log("Decoded (no verify) header & payload:");
            var parts = tokenString.Split('.');
            if (parts.Length == 3)
            {
                var headerJson = Base64UrlDecodeToString(parts[0]);
                var payloadJson = Base64UrlDecodeToString(parts[1]);
                Log("Header:\n" + PrettyJson(headerJson));
                Log("Payload:\n" + PrettyJson(payloadJson));
            }
            Log("");

            // 3) Verify signature and check role == admin
            Log("Verifying signature and checking role...");
            var validationParams = new TokenValidationParameters
            {
                ValidateIssuer = false,
                ValidateAudience = false,
                ValidateLifetime = true,
                ValidateIssuerSigningKey = true,
                IssuerSigningKey = signingKey,
                ClockSkew = TimeSpan.FromSeconds(30)
            };

            try
            {
                var principal = handler.ValidateToken(tokenString, validationParams, out var validatedToken);
                var roleClaim = principal.Claims.FirstOrDefault(c => c.Type == "role")?.Value;
                Log("Signature valid. role = " + roleClaim);
                if (roleClaim == "admin")
                {
                    Log("🎯 Secret message: The launch code is 007-OpenAI-Token\n");
                }
                else
                {
                    Log("Access denied — insufficient privileges\n");
                }
            }
            catch (Exception ex)
            {
                Log("Token validation failed: " + ex.Message + "\n");
            }

            // 4) Tamper with the payload (change role -> 'user') WITHOUT resigning and show verification fails
            Log("Tampering token payload (role -> 'user') without re-signing...");
            var headerB64 = parts[0];
            var payloadB64 = parts[1];
            var sigB64 = parts[2];

            var payloadJsonObj = JsonDocument.Parse(Base64UrlDecodeToString(payloadB64)).RootElement.Clone();
            using (var doc = JsonDocument.Parse(Base64UrlDecodeToString(payloadB64)))
            {
                var root = doc.RootElement;
                var payloadDict = new Dictionary<string, JsonElement>();
                foreach (var prop in root.EnumerateObject())
                    payloadDict[prop.Name] = prop.Value.Clone();

                // replace role
                payloadDict["role"] = JsonDocument.Parse("\"user\"").RootElement.Clone();

                // reconstruct payload JSON
                // Build a plain dictionary to serialize (JsonElement doesn't serialize directly well)
                var simple = new Dictionary<string, object>();
                foreach (var kv in payloadDict)
                {
                    // convert JsonElement to simple object (string/number/bool)
                    simple[kv.Key] = JsonElementToObject(kv.Value);
                }

                var newPayloadJson = JsonSerializer.Serialize(simple, new JsonSerializerOptions { WriteIndented = false });
                var newPayloadB64 = Base64UrlEncode(Encoding.UTF8.GetBytes(newPayloadJson));
                var tamperedToken = headerB64 + "." + newPayloadB64 + "." + sigB64;
                Log("Tampered token (unsigned):\n" + tamperedToken + "\n");

                // Attempt validation
                try
                {
                    handler.ValidateToken(tamperedToken, validationParams, out var _);
                    Log("Tampered token verified (unexpected)!\n");
                }
                catch (Exception ex)
                {
                    Log("Tampered token validation failed (expected): " + ex.Message + "\n");
                }
            }

            // 5) Attacker resigns the modified token with a different key
            Log("Attacker re-signs modified token with a different key (simulating compromise or attacker key)...");
            var attackerSecret = "attacker-key-456_attacker-key-456";
            var attackerKey = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(attackerSecret));
            // Recreate token with same claims but role=admin (attacker can sign with their key)
            var attackerDescriptor = new SecurityTokenDescriptor
            {
                Subject = new ClaimsIdentity(new[]
                {
                    new Claim("sub", "user-42"),
                    new Claim("name", "Alice Example"),
                    new Claim("role", "admin") // attacker claims admin
                }),
                Expires = DateTime.UtcNow.AddHours(1),
                SigningCredentials = new SigningCredentials(attackerKey, SecurityAlgorithms.HmacSha256Signature)
            };
            var attackerToken = handler.CreateToken(attackerDescriptor);
            var attackerTokenString = handler.WriteToken(attackerToken);
            Log("Attacker token (signed with attacker's key):\n" + attackerTokenString + "\n");

            // Server validates with original key -> should fail
            try
            {
                handler.ValidateToken(attackerTokenString, validationParams, out var _);
                Log("Attacker token validated with original key (unexpected)!\n");
            }
            catch (Exception ex)
            {
                Log("Attacker token validation against original key failed (expected): " + ex.Message + "\n");
            }

            // If server mistakenly used attackerKey as IssuerSigningKey, it would validate.
            var badValidationParams = new TokenValidationParameters
            {
                ValidateIssuer = false,
                ValidateAudience = false,
                ValidateLifetime = true,
                ValidateIssuerSigningKey = true,
                IssuerSigningKey = attackerKey
            };
            try
            {
                handler.ValidateToken(attackerTokenString, badValidationParams, out var _);
                Log("Attacker token validated with attacker's key (as expected if server used attacker key).\n");
            }
            catch (Exception ex)
            {
                Log("Unexpected: attacker token failed even with attacker's key: " + ex.Message + "\n");
            }

            Log("Demo complete.");
            Log("\n=== JWT Demo finished at " + DateTime.Now.ToString("u") + " ===");
            Log("");
            Log("Output saved to: " + outputPath);
            Console.WriteLine("\n(Also saved output to: " + outputPath + ")");
        }
        catch (Exception ex)
        {
            Log("Fatal error: " + ex.ToString());
        }
        finally
        {
            // Always flush & close writer
            if (logWriter != null)
            {
                logWriter.Flush();
                logWriter.Close();
                logWriter.Dispose();
            }
        }
    }

    // Log helper - writes to console and file
    static void Log(string message)
    {
        Console.WriteLine(message);
        if (logWriter != null)
        {
            logWriter.WriteLine(message);
        }
    }

    // Helpers:
    static string Base64UrlDecodeToString(string b64url)
    {
        int pad = 4 - (b64url.Length % 4);
        if (pad != 4) b64url += new string('=', pad);
        var bytes = Convert.FromBase64String(b64url.Replace('-', '+').Replace('_', '/'));
        return Encoding.UTF8.GetString(bytes);
    }

    static string Base64UrlEncode(byte[] bytes)
    {
        return Convert.ToBase64String(bytes)
            .TrimEnd('=')
            .Replace('+', '-')
            .Replace('/', '_');
    }

    static string PrettyJson(string json)
    {
        try
        {
            using var doc = JsonDocument.Parse(json);
            return JsonSerializer.Serialize(doc, new JsonSerializerOptions { WriteIndented = true });
        }
        catch
        {
            return json;
        }
    }

    static object JsonElementToObject(JsonElement el)
    {
        switch (el.ValueKind)
        {
            case JsonValueKind.String:
                return el.GetString();
            case JsonValueKind.Number:
                if (el.TryGetInt64(out long l)) return l;
                if (el.TryGetDouble(out double d)) return d;
                return el.GetDecimal();
            case JsonValueKind.True:
            case JsonValueKind.False:
                return el.GetBoolean();
            case JsonValueKind.Null:
                return null;
            default:
                // For arrays/objects return raw JSON string
                return el.GetRawText();
        }
    }
}
