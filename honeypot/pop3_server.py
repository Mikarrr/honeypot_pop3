#!/usr/bin/env python3
"""
POP3 Honeypot Server
Emulates a POP3 server and logs all interactions with automatic attack classification
"""

import asyncio
import sys
import json
import base64
from datetime import datetime
from typing import Optional, Dict, Tuple

from database import init_db, insert_log
from classifier import get_classifier


# Server configuration
LISTEN_HOST = '0.0.0.0'
LISTEN_PORT = 110
BANNER = '+OK POP3 server ready'

# Fake email messages for realism
FAKE_EMAILS = [
    {
        'id': 1,
        'size': 512,
        'content': '''From: admin@example.com
To: user@example.com
Subject: Welcome to our service
Date: Mon, 1 Jan 2024 12:00:00 +0000

Welcome! This is a test message.
Thank you for using our service.
'''
    },
    {
        'id': 2,
        'size': 384,
        'content': '''From: notifications@example.com
To: user@example.com
Subject: Account notification
Date: Tue, 2 Jan 2024 14:30:00 +0000

Your account is active.
'''
    }
]


class POP3Session:
    """Handles a single POP3 client session"""

    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        self.reader = reader
        self.writer = writer
        self.authenticated = False
        self.username = None
        self.messages = FAKE_EMAILS.copy()
        self.deleted_messages = set()

        # Get client address
        peername = writer.get_extra_info('peername')
        if peername:
            self.src_ip, self.src_port = peername[0], peername[1]
        else:
            self.src_ip, self.src_port = 'unknown', 0

        self.classifier = get_classifier()
        self.session_start = datetime.utcnow()

    async def send_response(self, response: str):
        """Send a response to the client"""
        try:
            self.writer.write(f"{response}\r\n".encode('utf-8'))
            await self.writer.drain()
            print(f"[{self.src_ip}] >> {response}")
        except Exception as e:
            print(f"[{self.src_ip}] Error sending response: {e}")

    async def handle_session(self):
        """Main session handler"""
        print(f"[{self.src_ip}:{self.src_port}] New connection")

        # Log connection
        self._log_event('connection', '', '', 'unknown', 0.0, {
            'note': 'Client connected'
        })

        # Send banner
        await self.send_response(BANNER)

        try:
            while True:
                # Read command (with timeout)
                try:
                    data = await asyncio.wait_for(
                        self.reader.readline(),
                        timeout=300.0  # 5 minute timeout
                    )
                except asyncio.TimeoutError:
                    print(f"[{self.src_ip}] Session timeout")
                    await self.send_response('-ERR Session timeout')
                    break

                if not data:
                    print(f"[{self.src_ip}] Client disconnected")
                    break

                # Decode command
                try:
                    command_line = data.decode('utf-8').strip()
                except UnicodeDecodeError:
                    command_line = data.decode('latin-1', errors='ignore').strip()

                if not command_line:
                    continue

                print(f"[{self.src_ip}] << {command_line}")

                # Parse command
                parts = command_line.split(None, 1)
                command = parts[0].upper() if parts else ''
                args = parts[1] if len(parts) > 1 else ''

                # Handle command
                should_quit = await self.handle_command(command, args, command_line)
                if should_quit:
                    break

        except Exception as e:
            print(f"[{self.src_ip}] Session error: {e}")
            self._log_event('error', command_line if 'command_line' in locals() else '', '',
                          'unknown', 0.0, {'error': str(e)})

        finally:
            # Log disconnection
            self._log_event('disconnection', '', '', 'unknown', 0.0, {
                'note': 'Client disconnected',
                'session_duration': str(datetime.utcnow() - self.session_start)
            })

            try:
                self.writer.close()
                await self.writer.wait_closed()
            except:
                pass

            print(f"[{self.src_ip}] Connection closed")

    async def handle_command(self, command: str, args: str, raw_command: str) -> bool:
        """
        Handle a POP3 command

        Returns True if session should quit
        """
        # USER command
        if command == 'USER':
            return await self.cmd_user(args, raw_command)

        # PASS command
        elif command == 'PASS':
            return await self.cmd_pass(args, raw_command)

        # QUIT command
        elif command == 'QUIT':
            return await self.cmd_quit(raw_command)

        # STAT command
        elif command == 'STAT':
            return await self.cmd_stat(raw_command)

        # LIST command
        elif command == 'LIST':
            return await self.cmd_list(args, raw_command)

        # RETR command
        elif command == 'RETR':
            return await self.cmd_retr(args, raw_command)

        # DELE command
        elif command == 'DELE':
            return await self.cmd_dele(args, raw_command)

        # RSET command
        elif command == 'RSET':
            return await self.cmd_rset(raw_command)

        # NOOP command
        elif command == 'NOOP':
            return await self.cmd_noop(raw_command)

        # UIDL command (optional)
        elif command == 'UIDL':
            return await self.cmd_uidl(args, raw_command)

        # TOP command (optional)
        elif command == 'TOP':
            return await self.cmd_top(args, raw_command)

        # Unknown command
        else:
            return await self.cmd_unknown(command, raw_command)

    async def cmd_user(self, username: str, raw_command: str) -> bool:
        """Handle USER command"""
        if not username:
            await self.send_response('-ERR Missing username')
            self._log_command('USER', raw_command, username, False)
            return False

        self.username = username
        await self.send_response(f'+OK User {username} accepted')
        self._log_command('USER', raw_command, username, True)
        return False

    async def cmd_pass(self, password: str, raw_command: str) -> bool:
        """Handle PASS command"""
        if not self.username:
            await self.send_response('-ERR No username given')
            self._log_command('PASS', raw_command, '', False)
            return False

        # Always fail authentication (it's a honeypot!)
        # But sometimes pretend to succeed for variety
        import random
        success = random.random() < 0.1  # 10% success rate

        if success:
            self.authenticated = True
            await self.send_response(f'+OK Logged in as {self.username}')
        else:
            await self.send_response('-ERR Authentication failed')

        # Log with classification
        self._log_auth_attempt(self.username, password, raw_command, success)
        return False

    async def cmd_quit(self, raw_command: str) -> bool:
        """Handle QUIT command"""
        if self.authenticated:
            # Delete marked messages
            remaining = len([m for m in self.messages if m['id'] not in self.deleted_messages])
            await self.send_response(f'+OK Logging out, {remaining} messages')
        else:
            await self.send_response('+OK Goodbye')

        self._log_command('QUIT', raw_command, '', True)
        return True

    async def cmd_stat(self, raw_command: str) -> bool:
        """Handle STAT command"""
        if not self.authenticated:
            await self.send_response('-ERR Not authenticated')
            self._log_command('STAT', raw_command, '', False, authenticated=False)
            return False

        active_messages = [m for m in self.messages if m['id'] not in self.deleted_messages]
        count = len(active_messages)
        total_size = sum(m['size'] for m in active_messages)

        await self.send_response(f'+OK {count} {total_size}')
        self._log_command('STAT', raw_command, '', True)
        return False

    async def cmd_list(self, args: str, raw_command: str) -> bool:
        """Handle LIST command"""
        if not self.authenticated:
            await self.send_response('-ERR Not authenticated')
            self._log_command('LIST', raw_command, args, False, authenticated=False)
            return False

        active_messages = [m for m in self.messages if m['id'] not in self.deleted_messages]

        if args:
            # List specific message
            try:
                msg_id = int(args)
                msg = next((m for m in active_messages if m['id'] == msg_id), None)
                if msg:
                    await self.send_response(f'+OK {msg["id"]} {msg["size"]}')
                else:
                    await self.send_response(f'-ERR No such message')
            except ValueError:
                await self.send_response('-ERR Invalid message number')
        else:
            # List all messages
            total_size = sum(m['size'] for m in active_messages)
            await self.send_response(f'+OK {len(active_messages)} messages ({total_size} octets)')
            for msg in active_messages:
                await self.send_response(f'{msg["id"]} {msg["size"]}')
            await self.send_response('.')

        self._log_command('LIST', raw_command, args, True)
        return False

    async def cmd_retr(self, args: str, raw_command: str) -> bool:
        """Handle RETR command"""
        if not self.authenticated:
            await self.send_response('-ERR Not authenticated')
            self._log_command('RETR', raw_command, args, False, authenticated=False)
            return False

        try:
            msg_id = int(args)
            msg = next((m for m in self.messages if m['id'] == msg_id), None)

            if msg and msg['id'] not in self.deleted_messages:
                await self.send_response(f'+OK {msg["size"]} octets')
                await self.send_response(msg['content'])
                await self.send_response('.')
                self._log_command('RETR', raw_command, args, True)
            else:
                await self.send_response('-ERR No such message')
                self._log_command('RETR', raw_command, args, False)
        except ValueError:
            await self.send_response('-ERR Invalid message number')
            self._log_command('RETR', raw_command, args, False)

        return False

    async def cmd_dele(self, args: str, raw_command: str) -> bool:
        """Handle DELE command"""
        if not self.authenticated:
            await self.send_response('-ERR Not authenticated')
            self._log_command('DELE', raw_command, args, False, authenticated=False)
            return False

        try:
            msg_id = int(args)
            msg = next((m for m in self.messages if m['id'] == msg_id), None)

            if msg:
                self.deleted_messages.add(msg_id)
                await self.send_response(f'+OK Message {msg_id} deleted')
                self._log_command('DELE', raw_command, args, True)
            else:
                await self.send_response('-ERR No such message')
                self._log_command('DELE', raw_command, args, False)
        except ValueError:
            await self.send_response('-ERR Invalid message number')
            self._log_command('DELE', raw_command, args, False)

        return False

    async def cmd_rset(self, raw_command: str) -> bool:
        """Handle RSET command"""
        if not self.authenticated:
            await self.send_response('-ERR Not authenticated')
            self._log_command('RSET', raw_command, '', False, authenticated=False)
            return False

        self.deleted_messages.clear()
        await self.send_response('+OK Reset successful')
        self._log_command('RSET', raw_command, '', True)
        return False

    async def cmd_noop(self, raw_command: str) -> bool:
        """Handle NOOP command"""
        await self.send_response('+OK')
        self._log_command('NOOP', raw_command, '', True)
        return False

    async def cmd_uidl(self, args: str, raw_command: str) -> bool:
        """Handle UIDL command (unique ID listing)"""
        if not self.authenticated:
            await self.send_response('-ERR Not authenticated')
            self._log_command('UIDL', raw_command, args, False, authenticated=False)
            return False

        active_messages = [m for m in self.messages if m['id'] not in self.deleted_messages]

        if args:
            try:
                msg_id = int(args)
                msg = next((m for m in active_messages if m['id'] == msg_id), None)
                if msg:
                    uid = f"msg{msg['id']:08d}"
                    await self.send_response(f'+OK {msg["id"]} {uid}')
                else:
                    await self.send_response('-ERR No such message')
            except ValueError:
                await self.send_response('-ERR Invalid message number')
        else:
            await self.send_response('+OK')
            for msg in active_messages:
                uid = f"msg{msg['id']:08d}"
                await self.send_response(f'{msg["id"]} {uid}')
            await self.send_response('.')

        self._log_command('UIDL', raw_command, args, True)
        return False

    async def cmd_top(self, args: str, raw_command: str) -> bool:
        """Handle TOP command (retrieve message headers + n lines)"""
        if not self.authenticated:
            await self.send_response('-ERR Not authenticated')
            self._log_command('TOP', raw_command, args, False, authenticated=False)
            return False

        try:
            parts = args.split()
            if len(parts) != 2:
                await self.send_response('-ERR Invalid arguments')
                return False

            msg_id = int(parts[0])
            lines = int(parts[1])

            msg = next((m for m in self.messages if m['id'] == msg_id), None)

            if msg and msg['id'] not in self.deleted_messages:
                content_lines = msg['content'].split('\n')
                top_content = '\n'.join(content_lines[:min(len(content_lines), lines + 5)])
                await self.send_response('+OK')
                await self.send_response(top_content)
                await self.send_response('.')
                self._log_command('TOP', raw_command, args, True)
            else:
                await self.send_response('-ERR No such message')
                self._log_command('TOP', raw_command, args, False)
        except (ValueError, IndexError):
            await self.send_response('-ERR Invalid arguments')
            self._log_command('TOP', raw_command, args, False)

        return False

    async def cmd_unknown(self, command: str, raw_command: str) -> bool:
        """Handle unknown command"""
        await self.send_response(f'-ERR Unknown command: {command}')
        self._log_event('invalid_command', raw_command, command, 'unknown', 0.0, {
            'command': command,
            'authenticated': self.authenticated
        })

        # Classify as protocol abuse
        classification, confidence, details = self.classifier.classify({
            'event_type': 'invalid_command',
            'src_ip': self.src_ip,
            'raw': raw_command,
            'parsed': command,
            'authenticated': self.authenticated,
            'command': command
        })

        if classification != 'unknown':
            self._update_last_log_classification(classification, confidence, details)

        return False

    def _log_command(self, command: str, raw: str, parsed: str, success: bool, authenticated: bool = None):
        """Log a POP3 command"""
        if authenticated is None:
            authenticated = self.authenticated

        event_data = {
            'event_type': 'command',
            'src_ip': self.src_ip,
            'raw': raw,
            'parsed': parsed,
            'authenticated': authenticated,
            'command': command,
            'success': success
        }

        classification, confidence, details = self.classifier.classify(event_data)

        self._log_event('command', raw, parsed, classification, confidence, {
            'command': command,
            'success': success,
            'authenticated': authenticated,
            **details
        })

    def _log_auth_attempt(self, username: str, password: str, raw: str, success: bool):
        """Log an authentication attempt"""
        # Don't log actual password in parsed field for security
        parsed = f"USER={username}"

        event_data = {
            'event_type': 'auth_attempt',
            'src_ip': self.src_ip,
            'raw': raw,
            'parsed': parsed,
            'username': username,
            'success': success
        }

        classification, confidence, details = self.classifier.classify(event_data)

        self._log_event('auth_attempt', raw, parsed, classification, confidence, {
            'username': username,
            'success': success,
            'password_length': len(password),
            **details
        })

    def _log_event(self, event_type: str, raw: str, parsed: str,
                   classification: str, confidence: float, details: Dict):
        """Log an event to database"""
        timestamp = datetime.utcnow().isoformat()
        day = timestamp.split('T')[0]

        # Encode raw if it contains non-ASCII
        try:
            raw.encode('ascii')
            raw_encoded = raw
        except (UnicodeEncodeError, AttributeError):
            raw_encoded = base64.b64encode(raw.encode('utf-8', errors='ignore')).decode('ascii')

        record = {
            'timestamp': timestamp,
            'day': day,
            'src_ip': self.src_ip,
            'src_port': self.src_port,
            'dst_port': LISTEN_PORT,
            'protocol': 'pop3',
            'event_type': event_type,
            'raw': raw_encoded,
            'parsed': parsed,
            'classification': classification,
            'confidence': confidence,
            'details': json.dumps(details),
            'headers': '{}'
        }

        insert_log(record)

    def _update_last_log_classification(self, classification: str, confidence: float, details: Dict):
        """Update classification of the most recent log entry (for unknown commands)"""
        # This would require updating the last inserted record
        # For simplicity, we log it as a new event
        pass


async def handle_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
    """Handle incoming client connection"""
    session = POP3Session(reader, writer)
    await session.handle_session()


async def main():
    """Main server loop"""
    print("=" * 60)
    print("POP3 Honeypot Server")
    print("=" * 60)
    print(f"Initializing database...")

    # Initialize database
    init_db()

    print(f"Starting server on {LISTEN_HOST}:{LISTEN_PORT}")

    # Start server
    server = await asyncio.start_server(handle_client, LISTEN_HOST, LISTEN_PORT)

    addrs = ', '.join(str(sock.getsockname()) for sock in server.sockets)
    print(f"Server listening on {addrs}")
    print("Ready to accept connections...")
    print("=" * 60)

    async with server:
        await server.serve_forever()


if __name__ == '__main__':
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("\n[!] Shutting down server...")
        sys.exit(0)
