import torch
from transformers import AutoTokenizer, AutoModelForCausalLM, BitsAndBytesConfig

MODEL_PATH = "/mnt/ai-ssd/firewall-llm/models/Qwen3-4B"

quantization_config = BitsAndBytesConfig(
    load_in_4bit=True,
    bnb_4bit_quant_type="nf4",
    bnb_4bit_compute_dtype=torch.float16,
    bnb_4bit_use_double_quant=True,
)

print("Loading tokenizer...")
tokenizer = AutoTokenizer.from_pretrained(
    MODEL_PATH,
    local_files_only=True,
)

print("Loading Qwen3-4B in 4-bit...")
model = AutoModelForCausalLM.from_pretrained(
    MODEL_PATH,
    quantization_config=quantization_config,
    device_map="auto",
    local_files_only=True,
)

print("Model loaded successfully.")

messages = [
    {
        "role": "system",
        "content": (
            "You generate Linux iptables firewall rules. "
            "Return only the iptables command or commands required. "
            "Do not include explanations, markdown, or commentary."
        )
    },
    {
        "role": "user",
        "content": "Allow the firewall host to initiate HTTPS connections to web server 10.0.1.20 on TCP port 443"
    }
]

text = tokenizer.apply_chat_template(    messages,
    tokenize=False,
    add_generation_prompt=True,
    enable_thinking=False,
)

inputs = tokenizer(
    text,
    return_tensors="pt",
).to(model.device)

with torch.no_grad():
    outputs = model.generate(
        **inputs,
        max_new_tokens=100,
        do_sample=False,
    )

generated_tokens = outputs[0][inputs["input_ids"].shape[1]:]

response = tokenizer.decode(
    generated_tokens,
    skip_special_tokens=True,
)

print("\nMODEL RESPONSE:")
print(response)
