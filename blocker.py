#!/usr/bin/env python3
"""
Website Blocker - Asymmetric Access Control
Easy to add sites, password-protected removal.
"""

import os
import sys
import subprocess
import hashlib
import getpass
from pathlib import Path

try:
    import bcrypt
    from rich.console import Console
    from rich.table import Table
    from rich.panel import Panel
    from rich.prompt import Prompt, Confirm
    from rich import print as rprint
except ImportError:
    print("Missing dependencies. Run: pip install rich bcrypt")
    sys.exit(1)

# Configuration
HOSTS_FILE = "/etc/hosts"
CONFIG_DIR = Path.home() / ".blocker"
PASSWORD_FILE = CONFIG_DIR / "password.hash"
BLOCKLIST_FILE = Path(__file__).parent / "blocklist.txt"

# Markers in hosts file
BLOCK_START = "# === BLOCKER START ==="
BLOCK_END = "# === BLOCKER END ==="

console = Console()


def check_root():
    """Ensure script is run with sudo."""
    if os.geteuid() != 0:
        console.print("[red]This script must be run with sudo![/red]")
        console.print("Run: [cyan]sudo python blocker.py[/cyan]")
        sys.exit(1)


def setup_config_dir():
    """Create config directory if it doesn't exist."""
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)


def unlock_file(filepath: str):
    """Remove schg flag to allow modifications."""
    try:
        subprocess.run(["chflags", "noschg", filepath], check=True, capture_output=True)
    except subprocess.CalledProcessError:
        pass  # File might not have the flag


def lock_file(filepath: str):
    """Add schg flag to prevent modifications."""
    try:
        subprocess.run(["chflags", "schg", filepath], check=True, capture_output=True)
    except subprocess.CalledProcessError as e:
        console.print(f"[yellow]Warning: Could not lock {filepath}[/yellow]")


def hash_password(password: str) -> bytes:
    """Hash password with bcrypt."""
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt())


def verify_password(password: str, hashed: bytes) -> bool:
    """Verify password against hash."""
    try:
        return bcrypt.checkpw(password.encode(), hashed)
    except Exception:
        return False


def is_password_set() -> bool:
    """Check if a password has been configured."""
    return PASSWORD_FILE.exists()


def get_stored_password() -> bytes:
    """Read stored password hash."""
    return PASSWORD_FILE.read_bytes()


def set_password(password: str):
    """Store a new password hash."""
    unlock_file(str(PASSWORD_FILE))
    PASSWORD_FILE.write_bytes(hash_password(password))
    lock_file(str(PASSWORD_FILE))


def prompt_for_password() -> bool:
    """Prompt user for password and verify it."""
    if not is_password_set():
        console.print("[red]No password set! Run setup first.[/red]")
        return False
    
    password = getpass.getpass("Enter password: ")
    stored = get_stored_password()
    
    if verify_password(password, stored):
        return True
    else:
        console.print("[red]Incorrect password![/red]")
        return False


def setup_password():
    """Initial password setup or password change."""
    if is_password_set():
        console.print("[yellow]Changing password requires current password.[/yellow]")
        if not prompt_for_password():
            return False
    
    console.print("\n[cyan]Set your blocker password[/cyan]")
    console.print("[dim]This is separate from your Mac password.[/dim]")
    console.print("[dim]If you forget it, you'll need to boot into recovery mode.[/dim]\n")
    
    while True:
        password = getpass.getpass("Enter new password: ")
        if len(password) < 4:
            console.print("[red]Password must be at least 4 characters.[/red]")
            continue
        
        confirm = getpass.getpass("Confirm password: ")
        if password != confirm:
            console.print("[red]Passwords don't match. Try again.[/red]")
            continue
        
        break
    
    set_password(password)
    console.print("[green]Password set successfully![/green]")
    return True


def read_hosts_file() -> str:
    """Read the hosts file content."""
    with open(HOSTS_FILE, "r") as f:
        return f.read()


def write_hosts_file(content: str):
    """Write content to hosts file."""
    unlock_file(HOSTS_FILE)
    with open(HOSTS_FILE, "w") as f:
        f.write(content)
    lock_file(HOSTS_FILE)
    flush_dns()


def flush_dns():
    """Flush macOS DNS cache."""
    try:
        subprocess.run(["dscacheutil", "-flushcache"], capture_output=True)
        subprocess.run(["killall", "-HUP", "mDNSResponder"], capture_output=True)
    except Exception:
        pass


def get_blocked_domains() -> list[str]:
    """Extract blocked domains from hosts file."""
    content = read_hosts_file()
    domains = []
    
    in_block = False
    for line in content.split("\n"):
        if BLOCK_START in line:
            in_block = True
            continue
        if BLOCK_END in line:
            in_block = False
            continue
        if in_block and line.strip() and not line.startswith("#"):
            # Extract domain from "0.0.0.0 domain.com"
            parts = line.split()
            if len(parts) >= 2:
                domains.append(parts[1])
    
    return sorted(set(domains))


def add_domain(domain: str) -> bool:
    """Add a domain to the blocklist. No password required."""
    domain = domain.lower().strip()
    
    # Basic validation
    if not domain or " " in domain:
        console.print("[red]Invalid domain.[/red]")
        return False
    
    # Remove protocol if present
    domain = domain.replace("https://", "").replace("http://", "")
    domain = domain.split("/")[0]  # Remove path
    
    current_domains = get_blocked_domains()
    if domain in current_domains:
        console.print(f"[yellow]{domain} is already blocked.[/yellow]")
        return False
    
    content = read_hosts_file()
    
    # If no block section exists, create it
    if BLOCK_START not in content:
        content = content.rstrip() + f"\n\n{BLOCK_START}\n{BLOCK_END}\n"
    
    # Add domain before BLOCK_END
    new_entry = f"0.0.0.0 {domain}\n0.0.0.0 www.{domain}\n"
    content = content.replace(BLOCK_END, new_entry + BLOCK_END)
    
    write_hosts_file(content)
    console.print(f"[green]Blocked {domain}[/green]")
    return True


def remove_domain(domain: str) -> bool:
    """Remove a domain from the blocklist. Password required."""
    domain = domain.lower().strip()
    
    current_domains = get_blocked_domains()
    if domain not in current_domains and f"www.{domain}" not in current_domains:
        console.print(f"[yellow]{domain} is not blocked.[/yellow]")
        return False
    
    content = read_hosts_file()
    lines = content.split("\n")
    new_lines = []
    
    for line in lines:
        # Keep line unless it's blocking this domain
        parts = line.split()
        if len(parts) >= 2 and parts[1] in [domain, f"www.{domain}"]:
            continue
        # Also check for base domain if www was passed
        if domain.startswith("www."):
            base = domain[4:]
            if len(parts) >= 2 and parts[1] in [base, domain]:
                continue
        new_lines.append(line)
    
    write_hosts_file("\n".join(new_lines))
    console.print(f"[green]Unblocked {domain}[/green]")
    return True


def view_blocked_sites():
    """Display all blocked sites in a table."""
    domains = get_blocked_domains()
    
    if not domains:
        console.print("[yellow]No sites currently blocked.[/yellow]")
        return
    
    # Filter out www duplicates for cleaner display
    base_domains = set()
    for d in domains:
        if d.startswith("www."):
            base_domains.add(d[4:])
        else:
            base_domains.add(d)
    
    table = Table(title="Blocked Sites", show_header=True)
    table.add_column("#", style="dim", width=4)
    table.add_column("Domain", style="cyan")
    
    for i, domain in enumerate(sorted(base_domains), 1):
        table.add_row(str(i), domain)
    
    console.print(table)
    console.print(f"\n[dim]Total: {len(base_domains)} sites blocked[/dim]")


def import_blocklist():
    """Import domains from the curated blocklist file."""
    if not BLOCKLIST_FILE.exists():
        console.print(f"[red]Blocklist file not found: {BLOCKLIST_FILE}[/red]")
        return
    
    domains = BLOCKLIST_FILE.read_text().strip().split("\n")
    domains = [d.strip() for d in domains if d.strip() and not d.startswith("#")]
    
    if not domains:
        console.print("[yellow]Blocklist file is empty.[/yellow]")
        return
    
    console.print(f"[cyan]Importing {len(domains)} domains...[/cyan]")
    
    current_domains = get_blocked_domains()
    new_domains = [d for d in domains if d not in current_domains]
    
    if not new_domains:
        console.print("[yellow]All domains already blocked.[/yellow]")
        return
    
    # Build new entries
    content = read_hosts_file()
    
    if BLOCK_START not in content:
        content = content.rstrip() + f"\n\n{BLOCK_START}\n{BLOCK_END}\n"
    
    new_entries = ""
    for domain in new_domains:
        new_entries += f"0.0.0.0 {domain}\n0.0.0.0 www.{domain}\n"
    
    content = content.replace(BLOCK_END, new_entries + BLOCK_END)
    write_hosts_file(content)
    
    console.print(f"[green]Imported {len(new_domains)} new domains![/green]")


def show_menu():
    """Display the main menu."""
    console.print()
    console.print(Panel.fit(
        "[bold cyan]Website Blocker[/bold cyan]\n"
        "[dim]Asymmetric access: easy to block, hard to unblock[/dim]",
        border_style="cyan"
    ))
    console.print()
    console.print("[1] View blocked sites")
    console.print("[2] Add site [dim](no password)[/dim]")
    console.print("[3] Remove site [dim](password required)[/dim]")
    console.print("[4] Import curated blocklist [dim](no password)[/dim]")
    console.print("[5] Change password")
    console.print("[6] Lock and exit")
    console.print()


def main():
    check_root()
    setup_config_dir()
    
    # First run setup
    if not is_password_set():
        console.print(Panel.fit(
            "[bold yellow]First Time Setup[/bold yellow]\n"
            "You need to set a password to protect site removal.",
            border_style="yellow"
        ))
        if not setup_password():
            sys.exit(1)
        
        # Offer to import blocklist
        if BLOCKLIST_FILE.exists():
            if Confirm.ask("\nImport curated blocklist now?", default=True):
                import_blocklist()
    
    # Main loop
    while True:
        show_menu()
        
        choice = Prompt.ask("Select option", choices=["1", "2", "3", "4", "5", "6"], default="1")
        
        if choice == "1":
            view_blocked_sites()
        
        elif choice == "2":
            domain = Prompt.ask("Enter domain to block")
            if domain:
                add_domain(domain)
        
        elif choice == "3":
            console.print("\n[yellow]Removing sites requires password verification.[/yellow]")
            if prompt_for_password():
                domain = Prompt.ask("Enter domain to unblock")
                if domain:
                    remove_domain(domain)
        
        elif choice == "4":
            import_blocklist()
        
        elif choice == "5":
            setup_password()
        
        elif choice == "6":
            # Ensure files are locked on exit
            lock_file(HOSTS_FILE)
            if PASSWORD_FILE.exists():
                lock_file(str(PASSWORD_FILE))
            console.print("[green]Files locked. Goodbye![/green]")
            break


if __name__ == "__main__":
    main()
