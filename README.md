# Recon WebUI - Advanced Penetration Testing Interface

A comprehensive web-based reconnaissance tool designed for penetration testers and security professionals. This modern interface provides multiple reconnaissance capabilities through an intuitive web interface.

## Features

### 🔍 Reconnaissance Tools
- **Port Scanner** - Scan open ports and identify services
- **Subdomain Enumeration** - Discover subdomains using multiple methods
- **DNS Lookup** - Query various DNS record types (A, AAAA, MX, NS, TXT, CNAME)
- **WHOIS Lookup** - Retrieve domain registration information
- **Directory Enumeration** - Find hidden directories and files
- **SSL/TLS Analysis** - Analyze SSL certificates and security
- **HTTP Headers Analysis** - Examine HTTP response headers for security issues
- **Technology Detection** - Identify technologies and frameworks used

### 🎨 Modern Interface
- Responsive design that works on desktop and mobile
- Real-time results with live updates
- Professional dark theme with gradient accents
- Interactive tool selection
- Tabbed results display
- Export functionality (JSON/CSV)

### ⚡ Performance
- Asynchronous scanning with progress indicators
- Configurable thread counts for directory enumeration
- Real-time WebSocket communication
- Efficient port scanning with timeout controls

## Installation

1. **Clone or download the project**
   ```bash
   cd "Recon WebUI"
   ```

2. **Install dependencies**
   ```bash
   npm install
   ```

3. **Start the server**
   ```bash
   npm start
   ```

4. **Open your browser**
   Navigate to `http://localhost:3000`

## Usage

### Basic Workflow

1. **Enter Target**: Input a domain, IP address, or URL
2. **Select Tools**: Choose which reconnaissance tools to run
3. **Configure Options**: Set specific parameters for each tool
4. **Start Scan**: Click "Start Reconnaissance" to begin
5. **View Results**: Monitor progress and examine results in real-time
6. **Export Data**: Download results in JSON or CSV format

### Tool Configuration

#### Port Scanner
- **Port Range**: Specify which ports to scan (default: 1-1000)
- **Service Detection**: Automatically identifies common services
- **State Detection**: Shows open, closed, or filtered ports

#### Subdomain Enumeration
- **DNS Brute Force**: Uses common subdomain wordlist
- **Certificate Transparency**: Queries CT logs for subdomains
- **DNSRecon**: Advanced DNS reconnaissance

#### DNS Lookup
- **Record Types**: A, AAAA, MX, NS, TXT, CNAME
- **TTL Information**: Shows time-to-live values
- **Multiple Records**: Handles multiple records per type

#### Directory Enumeration
- **Thread Count**: Configure concurrent requests (1-50)
- **Status Codes**: Shows HTTP response codes
- **Response Times**: Measures server response times

### Security Considerations

⚠️ **Important**: This tool is designed for authorized penetration testing only.

- Only use on systems you own or have explicit permission to test
- Respect rate limits and don't overload target servers
- Follow responsible disclosure practices
- Comply with local laws and regulations

## API Endpoints

### WebSocket Events
- `startScan` - Begin reconnaissance scan
- `scanStarted` - Scan initialization confirmation
- `toolCompleted` - Individual tool completion
- `scanCompleted` - Full scan completion
- `scanError` - Error handling

### HTTP Endpoints
- `GET /api/scan/status` - Get current scan status
- `POST /api/export` - Export results (JSON/CSV)

## Technical Details

### Backend Technologies
- **Node.js** - Runtime environment
- **Express.js** - Web framework
- **Socket.IO** - Real-time communication
- **DNS** - Native DNS resolution
- **Axios** - HTTP client
- **Cheerio** - HTML parsing

### Frontend Technologies
- **Vanilla JavaScript** - No framework dependencies
- **CSS3** - Modern styling with gradients and animations
- **Font Awesome** - Icon library
- **Google Fonts** - Typography

### Port Scanning
- Uses native Node.js `net` module
- Configurable timeouts (default: 2 seconds)
- Service identification for common ports
- State detection (open/closed/filtered)

### Subdomain Discovery
- DNS brute force with common wordlist
- Certificate Transparency log queries
- Multiple resolution methods
- IP address resolution

## Customization

### Adding New Tools
1. Add tool card to HTML
2. Implement backend function in `server.js`
3. Add frontend handling in `script.js`
4. Update results display tables

### Styling
- Modify `styles.css` for visual changes
- CSS variables for easy theme customization
- Responsive breakpoints for mobile support

## Troubleshooting

### Common Issues

**Port scanning not working**
- Check if target is reachable
- Verify firewall settings
- Try different port ranges

**DNS lookups failing**
- Ensure internet connectivity
- Check DNS server configuration
- Verify domain format

**Subdomain enumeration slow**
- Reduce thread count
- Check target rate limits
- Use smaller wordlists

### Error Messages
- "Target not reachable" - Check network connectivity
- "DNS resolution failed" - Verify domain format
- "Port scan timeout" - Target may be filtering connections

## Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Test thoroughly
5. Submit a pull request

## License

MIT License - See LICENSE file for details

## Disclaimer

This tool is for educational and authorized testing purposes only. Users are responsible for ensuring they have proper authorization before testing any systems. The authors are not responsible for any misuse of this tool.

## Support

For issues, questions, or contributions:
- Create an issue on the project repository
- Follow responsible disclosure for security vulnerabilities
- Provide detailed information when reporting bugs

---

**Remember**: Always obtain proper authorization before performing any security testing!
