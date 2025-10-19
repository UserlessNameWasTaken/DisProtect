import os
import re
import json
import asyncio
import discord
import aiohttp
from discord.ext import commands
from dotenv import load_dotenv

# === Load Environment Variables ===
load_dotenv()
TOKEN = os.getenv("DISCORD_TOKEN")
VIRUSTOTAL_API_KEY = os.getenv("VT_API_KEY")
URLSCAN_API_KEY = os.getenv("URLSCAN_API_KEY")

# === Discord Bot Setup ===
intents = discord.Intents.default()
intents.messages = True
intents.message_content = True
bot = commands.Bot(command_prefix="!", intents=intents)

URL_REGEX = r"(https?://[^\s]+)"
CONFIG_FILE = "server_config.json"

# === Config Helpers ===
def load_config():
    if os.path.exists(CONFIG_FILE):
        with open(CONFIG_FILE, "r") as f:
            return json.load(f)
    return {}

def save_config(data):
    with open(CONFIG_FILE, "w") as f:
        json.dump(data, f, indent=4)

server_configs = load_config()

def get_alert_channel_id(guild_id):
    return server_configs.get(str(guild_id), {}).get("alert_channel_id")

def set_alert_channel_id(guild_id, channel_id):
    if str(guild_id) not in server_configs:
        server_configs[str(guild_id)] = {}
    server_configs[str(guild_id)]["alert_channel_id"] = channel_id
    save_config(server_configs)

# === VirusTotal Scan ===
async def scan_virustotal(url):
    # Validate API key
    if not VIRUSTOTAL_API_KEY:
        return {"error": "VirusTotal API key is not set"}

    headers = {"x-apikey": str(VIRUSTOTAL_API_KEY)}
    import base64
    try:
        async with aiohttp.ClientSession() as session:
            # Submit the URL for analysis
            async with session.post("https://www.virustotal.com/api/v3/urls", headers=headers, data={"url": url}) as resp:
                if resp.status != 200:
                    try:
                        text = await resp.text()
                    except Exception:
                        text = ""
                    return {"error": f"VirusTotal submission failed: {resp.status} {text}"}
                data = await resp.json()
                analysis_id = data.get("data", {}).get("id")
                # Always use base64-urlsafe-encoded URL (without padding) for url_id
                url_id = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")

            if not analysis_id:
                return {"error": "VirusTotal did not return an analysis id"}

            # Poll the analysis endpoint until it's completed or we timeout.
            analysis_url = f"https://www.virustotal.com/api/v3/analyses/{analysis_id}"
            timeout_seconds = 30
            poll_interval = 3.0
            elapsed = 0.0
            while elapsed < timeout_seconds:
                async with session.get(analysis_url, headers=headers) as analysis_resp:
                    if analysis_resp.status != 200:
                        try:
                            text = await analysis_resp.text()
                        except Exception:
                            text = ""
                        return {"error": f"VirusTotal analysis fetch failed: {analysis_resp.status} {text}"}

                    analysis_data = await analysis_resp.json()
                    status = analysis_data.get("data", {}).get("attributes", {}).get("status")
                    if status == "completed":
                        break

                await asyncio.sleep(poll_interval)
                elapsed += poll_interval
                poll_interval = min(poll_interval * 1.5, 5.0)

            if elapsed >= timeout_seconds:
                return {"error": "VirusTotal analysis timed out"}

            # Now fetch the real stats from the /urls/{url_id} endpoint
            url_report_url = f"https://www.virustotal.com/api/v3/urls/{url_id}"
            max_retries = 5
            delay_seconds = 2
            for attempt in range(max_retries):
                await asyncio.sleep(delay_seconds)
                async with session.get(url_report_url, headers=headers) as url_report_resp:
                    if url_report_resp.status == 404:
                        print(f"[DEBUG] VirusTotal url report 404, attempt {attempt+1}/{max_retries}")
                        continue  # try again after delay
                    if url_report_resp.status != 200:
                        try:
                            text = await url_report_resp.text()
                        except Exception:
                            text = ""
                        return {"error": f"VirusTotal url report fetch failed: {url_report_resp.status} {text}"}
                    url_report_data = await url_report_resp.json()
                    print(f"[DEBUG] VirusTotal url report response: {url_report_data}")
                    return url_report_data
            return {"error": "VirusTotal url report not available after retries (404)"}
    except Exception as e:
        return {"error": f"VirusTotal request error: {e}"}

# === URLScan.io Scan ===
async def scan_urlscan(url):
    # Validate API key
    if not URLSCAN_API_KEY:
        return {"error": "URLScan API key is not set"}

    headers = {"API-Key": str(URLSCAN_API_KEY), "Content-Type": "application/json"}
    json_data = {"url": url, "visibility": "private"}
    try:
        async with aiohttp.ClientSession() as session:
            async with session.post("https://urlscan.io/api/v1/scan/", headers=headers, json=json_data) as resp:
                if resp.status != 200:
                    try:
                        text = await resp.text()
                    except Exception:
                        text = ""
                    return {"error": f"URLScan submission failed: {resp.status} {text}"}
                return await resp.json()
    except Exception as e:
        return {"error": f"URLScan request error: {e}"}

# === Command: Set Alert Channel ===
@bot.command(name="setalertchannel")
@commands.has_permissions(manage_guild=True)
async def set_alert_channel(ctx, *, channel_input: str):
    """Sets the channel where link alerts will be sent. Can mention channel or use its name."""
    # Try resolving by mention
    print(f"Command recieved: {channel_input}")
    await ctx.send("Command triggered!")
    
    channel = None
    if ctx.message.channel_mentions:
        channel = ctx.message.channel_mentions[0]
    else:
        # Try resolving by name
        for ch in ctx.guild.text_channels:
            if ch.name == channel_input.strip("#"):
                channel = ch
                break

    if not channel:
        await ctx.send("❌ Could not find a valid text channel. Mention it or use the exact channel name.")
        return

    set_alert_channel_id(ctx.guild.id, channel.id)
    await ctx.send(f"✅ Alert channel set to {channel.mention}")


@set_alert_channel.error
async def set_alert_channel_error(ctx, error):
    if isinstance(error, commands.MissingPermissions):
        await ctx.send("🚫 You need 'Manage Server' permissions to use this command.")
    elif isinstance(error, commands.BadArgument):
        await ctx.send("❌ Please mention a valid text channel (e.g., `!setalertchannel #link-reports`).")



@bot.command(name="checklink")
@commands.has_permissions(manage_guild=True)
async def check_link(ctx, url: str):
    """Manually scans a URL and posts the result to the server's alert channel."""
    
    alert_channel_id = get_alert_channel_id(ctx.guild.id)
    if not alert_channel_id:
        await ctx.send("⚠️ No alert channel set. Please set it using `!setalertchannel #channel` first.")
        return

    alert_channel = bot.get_channel(alert_channel_id)
    if not alert_channel:
        await ctx.send("⚠️ Alert channel not found in this server. Check the channel permissions.")
        return

    await ctx.send(f"🔍 Scanning URL: {url}")

    # Perform scans
    vt_data = await scan_virustotal(url)
    us_data = await scan_urlscan(url)

    # Debug: print full VirusTotal response
    print("[DEBUG] Full VirusTotal URL report:", vt_data)
    vt_stats = vt_data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
    print("[DEBUG] VirusTotal stats:", vt_stats)
    malicious = vt_stats.get("malicious", 0)
    suspicious = vt_stats.get("suspicious", 0)
    harmless = vt_stats.get("harmless", 0)
    undetected = vt_stats.get("undetected", 0)

    # Determine color and threat level
    if malicious > 0:
        color = discord.Color.red()
        threat_level = "⚠️ Malicious"
    elif suspicious > 0:
        color = discord.Color.orange()
        threat_level = "🟠 Suspicious"
    else:
        color = discord.Color.green()
        threat_level = "✅ Safe"

    # Build embed
    embed = discord.Embed(
        title="🔗 Manual Link Security Report",
        description=f"**URL:** {url}",
        color=color
    )
    embed.add_field(name="Threat Level", value=threat_level, inline=False)
    embed.add_field(name="VirusTotal Stats", value=f"""
    🟥 Malicious: {malicious}
    🟧 Suspicious: {suspicious}
    🟩 Harmless: {harmless}
    ⬜ Undetected: {undetected}
    """, inline=False)

    if "error" not in us_data:
        embed.add_field(
            name="URLScan.io Result",
            value=f"[View Scan]({us_data.get('result', 'https://urlscan.io')})",
            inline=False
        )
    else:
        embed.add_field(
            name="URLScan.io Result",
            value="❌ Scan failed or API limit reached",
            inline=False
        )

    embed.set_footer(text=f"Requested by {ctx.author}")

    # Ping mods/admins if dangerous
    if malicious > 0 or suspicious > 0:
        mention_roles = [
            r.mention for r in ctx.guild.roles
            if "mod" in r.name.lower() or "admin" in r.name.lower()
        ]
        mentions = " ".join(mention_roles) if mention_roles else "@here"
        await alert_channel.send(content=f"{mentions} 🚨 Manual check detected a potentially unsafe link!", embed=embed)
    else:
        await alert_channel.send(embed=embed)

    await ctx.send("✅ Scan complete. Report posted to the alert channel.")


# === Event: Bot Ready ===
@bot.event
async def on_ready():
    print(f"✅ Logged in as {bot.user.name}")

# === Event: On Message ===
@bot.event
async def on_message(message):
    if message.author.bot:
        return
        
    # Find URLs. If there are none, process commands and return.
    urls = re.findall(URL_REGEX, message.content)
    if not urls:
        await bot.process_commands(message)
        return
        
    # Ignore messages that start with the command prefix
    if message.content.startswith(bot.command_prefix):
        await bot.process_commands(message)
        return

    alert_channel_id = get_alert_channel_id(message.guild.id)
    if not alert_channel_id:
        print(f"⚠️ No alert channel set for guild {message.guild.name}")
        return

    alert_channel = bot.get_channel(alert_channel_id)
    if not alert_channel:
        print(f"⚠️ Alert channel not found in {message.guild.name}")
        return

    for url in urls:
        vt_data = await scan_virustotal(url)
        us_data = await scan_urlscan(url)

        # Debug: print full VirusTotal response
        print("[DEBUG] Full VirusTotal URL report:", vt_data)
        vt_stats = vt_data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
        print("[DEBUG] VirusTotal stats:", vt_stats)
        malicious = vt_stats.get("malicious", 0)
        suspicious = vt_stats.get("suspicious", 0)
        harmless = vt_stats.get("harmless", 0)
        undetected = vt_stats.get("undetected", 0)

        # Determine color and threat level
        if malicious > 0:
            color = discord.Color.red()
            threat_level = "⚠️ Malicious"
        elif suspicious > 0:
            color = discord.Color.orange()
            threat_level = "🟠 Suspicious"
        else:
            color = discord.Color.green()
            threat_level = "✅ Safe"

        # Build the embed
        embed = discord.Embed(
            title="🔗 Link Security Report",
            description=f"**URL:** {url}",
            color=color
        )
        embed.add_field(name="Threat Level", value=threat_level, inline=False)
        embed.add_field(name="VirusTotal Stats", value=f"""
        🟥 Malicious: {malicious}
        🟧 Suspicious: {suspicious}
        🟩 Harmless: {harmless}
        ⬜ Undetected: {undetected}
        """, inline=False)

        if "error" not in us_data:
            embed.add_field(
                name="URLScan.io Result",
                value=f"[View Scan]({us_data.get('result', 'https://urlscan.io')})",
                inline=False
            )
        else:
            embed.add_field(
                name="URLScan.io Result",
                value="❌ Scan failed or API limit reached",
                inline=False
            )

        embed.set_footer(text=f"Reported by {message.author}")

        # Ping moderators/admins if dangerous
        if malicious > 0 or suspicious > 0:
            mention_roles = [
                r.mention for r in message.guild.roles
                if "mod" in r.name.lower() or "admin" in r.name.lower()
            ]
            mentions = " ".join(mention_roles) if mention_roles else "@here"
            await alert_channel.send(content=f"{mentions} 🚨 Potentially unsafe link detected!", embed=embed)
        else:
            await alert_channel.send(embed=embed)
            
    # Process any commands once after handling URL scanning.
    print("Processing Commands...")
    await bot.process_commands(message)

bot.run(TOKEN)
