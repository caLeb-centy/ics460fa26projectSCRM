from transformers import AutoTokenizer, TrainingArguments, Trainer, AutoModelForCausalLM, DataCollatorForLanguageModeling
from datasets import load_dataset
from peft import LoraConfig, get_peft_model
import torch


MODEL_PATH = "/mnt/ai-ssd/firewall-llm/models/Qwen3-4B"
OUTPUT_DIR = "./qwen3-4b-iptables-lora"

# load tokenizer
tokenizer = AutoTokenizer.from_pretrained(MODEL_PATH)
if tokenizer.pad_token is None:
    tokenizer.pad_token = tokenizer.eos_token

# load base model
model = AutoModelForCausalLM.from_pretrained(
    MODEL_PATH,
    torch_dtype = torch.float16,
    device_map = "auto"
)
model.config.use_cache = False

# Apply lora configuration for Qwen3
lora_config = LoraConfig(
    r = 16,
    lora_alpha=32,
    target_modules=[
        "q_proj",
        "k_proj",
        "v_proj",
        "o_proj"
    ],
    lora_dropout= 0.05,
    bias="none",
    task_type="CAUSAL_LM"
)
model = get_peft_model(model, lora_config)
model.print_trainable_parameters()

def tokenize_function(entry):
    text = tokenizer.apply_chat_template(
        entry["messages"],
        tokenize=False,
        add_generation_prompt=False
    )
    tokenized = tokenizer(text, truncation=True, max_length=512,  add_special_tokens=False)
    tokenized["labels"] = tokenized["input_ids"].copy()

    return tokenized

def load_data(file):
    dataset = load_dataset("json", data_files = file)

    # Split data into 80% Train /20% Validation set
    split_dataset = dataset["train"].train_test_split(test_size = 0.2, seed=42)
    tokenized_dataset = split_dataset.map(
        tokenize_function,
        remove_columns = split_dataset["train"].column_names
    )

    return tokenized_dataset

def training_block(tokenized):

    training_args = TrainingArguments(
        output_dir = OUTPUT_DIR,
        per_device_train_batch_size=2,
        per_device_eval_batch_size=2,
        learning_rate=2e-4,
        num_train_epochs=3,
        eval_strategy="epoch",
        save_strategy= "epoch",
        save_total_limit=2,
        logging_steps = 10,
        fp16 = True,
        report_to = "none"
    )

    data_collator = DataCollatorForLanguageModeling(
        tokenizer = tokenizer, mlm = False
    )
    #Intialize Trainer and Train
    trainer = Trainer(
        model=model,
        args=training_args,
        train_dataset=tokenized["train"],
        eval_dataset=tokenized["test"],
        data_collator = data_collator

    )
    print("Starting Qwen3-4B LoRa training...")
    trainer.train()
    model.save_pretrained(OUTPUT_DIR)
    tokenizer.save_pretrained(OUTPUT_DIR)
    print("Training completed")
if __name__ == "__main__":
    tokenized_data = load_data("processedDataSet.json")

    training_block(tokenized_data)

    print("Dataset ready:", tokenized_data)
    print("You're going to train qwen3")