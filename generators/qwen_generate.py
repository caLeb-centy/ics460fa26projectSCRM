import torch
from transformers import AutoTokenizer, AutoModelForCausalLM, BitsAndBytesConfig


MODEL_PATH = "/mnt/ai-ssd/firewall-llm/models/Qwen3-4B"

tokenizer = None
model = None

quantization = BitsAndBytesConfig(
    load_in_4bit=True,
    bnb_4bit_quant_type="nf4",
    bnb_4bit_compute_dtype=torch.float16,
    bnb_4bit_use_double_quant=True,
)


def load_model():
    global tokenizer, model

    if tokenizer is not None and model is not None:
        return tokenizer, model

    model = AutoModelForCausalLM.from_pretrained(
        MODEL_PATH,
        quantization_config=quantization,
        device_map="auto",
        local_files_only=True,
    )

    tokenizer = AutoTokenizer.from_pretrained(
        MODEL_PATH,
        local_files_only=True,
    )

    return tokenizer, model


def generate_config(prompt, feedback=None):
    tokenizer, model = load_model()

    messages = [
        {
            "role": "system",
            "content": (
                "You generate Linux Iptables firewall rules. "
                "return only the iptables command or commands required. "
                "do not include explanations, markdown or commentary."
            ),
        },
        {
            "role": "user",
            "content": prompt,
        },
    ]

    if feedback is not None:
        messages.append(
            {
                "role": "user",
                "content": (
                    "The previous firewall configuration failed validation.\n"
                    f"feedback: {feedback}\n"
                    "Generate a corrected iptables configuration."
                )
            }
        )

    text = tokenizer.apply_chat_template(
        messages,
        tokenize=False,
        add_generation_prompt=True,
        enable_thinking=False,
    )

    model_inputs = tokenizer(text, return_tensors="pt").to(model.device)

    # just used for prototype, delete after
    with torch.no_grad(): 
        generated_ids = model.generate(
            **model_inputs,
            max_new_tokens=100,
            do_sample=False,
        )

    output_ids = generated_ids[0][model_inputs["input_ids"].shape[1]:]

    firewall_config = tokenizer.decode(output_ids, skip_special_tokens = True).strip()


    return firewall_config

if __name__ == "__main__":
    prompt = "Allow SSH from 10.0.0.10 to 10.0.0.20"

    result = generate_config(
        prompt,
        feedback="The previous rule denied SSH. Expected ALLOW, actual DENY.",
    )

    print(result)
