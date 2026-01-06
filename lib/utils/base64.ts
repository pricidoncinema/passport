export function base64urlEncode(buf: Buffer | string) {
	const s = typeof buf === 'string' ? Buffer.from(buf) : buf

	return s
		.toString('base64')
		.replace(/\+/g, '-')
		.replace(/\//g, '_')
		.replace(/=+$/, '')
}

export function base64urlDecode(str: string) {
	str = str.replace(/-/g, '+').replace(/_/, '/')

	while (str.length % 4) str += '='

	return Buffer.from(str, 'base64').toString()
}
