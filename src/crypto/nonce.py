class NonceManager:
    """
    Manages the generation of strictly unique 96-bit (12-byte) nonces.
    Uses a stateful monotonic counter to guarantee no nonce is ever reused
    with the same cryptographic key.
    """
    
    def __init__(self, starting_value: int = 0):
        # Initialize the internal state. 
        # In a real-world system, this might start at a saved state, 
        # but 0 is perfect for an in-memory session.
        self._counter = starting_value
        
        # 96 bits allows for 2^96 unique nonces
        self._max_value = (1 << 96) - 1

    def get_next_nonce(self) -> bytes:
        """
        Retrieves the next unique 12-byte nonce and increments the internal state.
        
        Returns:
            bytes: A 12-byte string representing the nonce.
        """
        if self._counter > self._max_value:
            # Good engineering practice: Prevent silent wrapping.
            # If a system hits 2^96, the key must be rotated.
            raise OverflowError("Nonce counter exceeded 96 bits. Key exhaustion reached.")
        
        # Convert the integer to exactly 12 bytes using big-endian byte order
        nonce_bytes = self._counter.to_bytes(12, byteorder='big')
        
        # Strictly increment the counter so the next call is mathematically guaranteed 
        # to yield a different 12-byte value.
        self._counter += 1
        
        return nonce_bytes