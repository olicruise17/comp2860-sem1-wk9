from saes import SimplifiedAES
from Cryptodome.Random import get_random_bytes
from Cryptodome.Util.strxor import strxor
from Cryptodome.Util.Padding import pad, unpad

class SAES_CBC:
    '''
    This class should implement CBC mode of encryption/decryption for the Simplified AES cipher (saes.py)

    Attributes:
        key (bytes): key for encryption/decryption (must be 2 bytes long)
        iv (bytes): initialisation vector (must be 2 bytes long)
        block_cipher (SimplifiedAES): an instance of the SimplifiedAES cipher class using key
    '''
    def __init__(self, key : bytes, iv : bytes = None) -> None:
        self.blocksize=2
        if len(key) == self.blocksize:
            self.key = key
        else:
            raise ValueError('Key size must be equal to Simplified AES blocksize (2 bytes)')
        if iv is None:
            self.iv = get_random_bytes(self.blocksize)
        else:
            if len(iv) == self.blocksize:
                self.iv = iv
            else:
                raise ValueError('Initialisation vector size must be equal to Simplified AES blocksize (2 bytes)')
        self.block_cipher = SimplifiedAES(self.key)

    def encrypt(self, plaintext: bytes) -> bytes:
        '''
        This function should implement CBC mode of encryption for ``self.block_cipher``

        Parameters:
            plaintext (bytes): plaintext to be encrypted
        Returns:
            bytes: the ciphertext
        '''
        # sets a empty byte object for ciphertext
        ciphertext = b''

        # calculates number of blocks
        no_blocks = math.ceil(len(plaintext) / self.blocksize)

        # creates SAES cipher object using key
        saes = SimplifiedAES(key)

        # creates a variable called previous which initialises to self.iv
        previous = self.iv

        # loops through every block
        for i in range(no_blocks):
            temp = b''

            # creates a variable called current_block that stores the block currently being looked at
            current_block = plaintext[self.blocksize*i:(self.blocksize*(i+1))]

            # loops through every element in each block and XORs it with corresponding value in previous
            for x in range(self.blocksize):
                temp += bytes([current_block[x] ^ previous[x]])

            # encrypts temp variable to give ciphertext value for that block
            c = saes.encrypt(temp)

            # adds it to ciphertext byte object
            ciphertext += c

            # sets next previous to c
            previous = c


    def decrypt(self, ciphertext: bytes) -> bytes:
        '''
        This function should implement CBC mode of decryption for ``self.block_cipher``

        Parameters:
            ciphertext (bytes): ciphertext to be decrypted
        Returns:
            bytes: the plaintext
        '''

        # creates empty byte object for plaintext
        plaintext = b''

        # calculates number of blocks
        no_blocks = math.ceil(len(ciphertext) / self.blocksize)

        # creates SAES cipher object using key
        saes = SimplifiedAES(key)

        # creates variable previous that is initialised to self.iv
        previous = self.iv

        # loops through every block
        for i in range(no_blocks):
            p = b''

            # creates variable current_block that holds values in block currently being looked at
            current_block = ciphertext[self.blocksize*i:(self.blocksize*(i+1))]

            # decrypts the current block
            temp = saes.decrypt(current_block)

            # loops through every value in decrypted block and XORs it with corresponding value in previous
            for x in range(self.blocksize):
                p += bytes([temp[x] ^ previous[x]])

            # adds p to plaintext
            plaintext += p

            # sets previous to current_block
            previous = current_block

        return plaintext

if __name__ == '__main__':
    key = get_random_bytes(2)
    print(key.hex())
    iv = get_random_bytes(2)
    print(iv.hex())
    saes_cbc = SAES_CBC(key,iv)
    plaintext = b'The quick brown fox jumps over the lazy dog'
    padded_plaintext = pad(plaintext, 2)
    print(padded_plaintext)
    ciphertext = saes_cbc.encrypt(padded_plaintext)
    print(ciphertext.hex())
    decrypted = saes_cbc.decrypt(ciphertext)
    print(decrypted)
    unpadded_decrypted = unpad(decrypted, 2)
    print(unpadded_decrypted)
