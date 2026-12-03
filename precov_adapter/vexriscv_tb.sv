`timescale 1ns/1ps
module PreCovVexDriver;
  localparam logic [31:0] BOOT_ADDR = 32'h80000000;
  localparam logic [31:0] STOP_ADDR = 32'hf00fff20;
  localparam logic [31:0] REG_DUMP_ADDR = 32'hf00fff28;
  localparam integer MEMORY_WORDS = 16384;
  bit clock = 0;
  bit reset = 1;
  always #5 clock = ~clock;

  logic [31:0] memory [0:MEMORY_WORDS-1];
  wire instruction_valid;
  wire [31:0] instruction_address;
  wire [2:0] instruction_size;
  logic [31:0] instruction_response_address = BOOT_ADDR;
  logic [3:0] instruction_words_left = 0;
  wire data_valid, data_write;
  wire [31:0] data_address, data_value;
  wire [3:0] data_mask;
  wire [2:0] data_size;
  logic [31:0] data_response_address = BOOT_ADDR;
  logic [3:0] data_words_left = 0;
  longint unsigned max_cycles = 100000;
  string image;

  function automatic logic in_memory(input logic [31:0] address);
    return address >= BOOT_ADDR && address < BOOT_ADDR + 4 * MEMORY_WORDS;
  endfunction

  wire [31:0] instruction_response = in_memory(instruction_response_address)
    ? memory[(instruction_response_address - BOOT_ADDR) >> 2] : 32'b0;
  wire [31:0] data_response = in_memory(data_response_address)
    ? memory[(data_response_address - BOOT_ADDR) >> 2] : 32'b0;

  VexRiscv dut (
    .clk(clock), .reset(reset), .debugReset(reset),
    .timerInterrupt(1'b0), .externalInterrupt(1'b0), .softwareInterrupt(1'b0),
    .debug_bus_cmd_valid(1'b0), .debug_bus_cmd_payload_wr(1'b0),
    .debug_bus_cmd_payload_address(8'b0), .debug_bus_cmd_payload_data(32'b0),
    .iBus_cmd_valid(instruction_valid), .iBus_cmd_ready(instruction_words_left == 0),
    .iBus_cmd_payload_address(instruction_address), .iBus_cmd_payload_size(instruction_size),
    .iBus_rsp_valid(instruction_words_left != 0),
    .iBus_rsp_payload_data(instruction_response),
    .iBus_rsp_payload_error(!in_memory(instruction_response_address)),
    .dBus_cmd_valid(data_valid), .dBus_cmd_ready(data_words_left == 0),
    .dBus_cmd_payload_wr(data_write), .dBus_cmd_payload_address(data_address),
    .dBus_cmd_payload_data(data_value), .dBus_cmd_payload_size(data_size),
    .dBus_cmd_payload_mask(data_mask), .dBus_rsp_valid(data_words_left != 0),
    .dBus_rsp_payload_last(data_words_left == 1),
    .dBus_rsp_payload_data(data_response),
    .dBus_rsp_payload_error(!in_memory(data_response_address))
  );

  initial begin
    if (!$value$plusargs("image=%s", image)) $fatal(1, "Missing +image");
    void'($value$plusargs("max-cycles=%d", max_cycles));
    for (int index = 0; index < MEMORY_WORDS; index++) memory[index] = 0;
    $readmemh(image, memory);
    repeat (10) @(negedge clock);
    reset = 0;
    repeat (max_cycles) @(negedge clock);
    $fatal(1, "Cycle limit exceeded");
  end

  always @(posedge clock) begin
    if (!reset) begin
      if (instruction_words_left != 0) begin
        instruction_words_left <= instruction_words_left - 1;
        instruction_response_address <= instruction_response_address + 4;
      end else if (instruction_valid) begin
        instruction_words_left <= instruction_size == 5 ? 8 : 1;
        instruction_response_address <= instruction_address;
      end

      if (data_words_left != 0) begin
        data_words_left <= data_words_left - 1;
        data_response_address <= data_response_address + 4;
      end else if (data_valid) begin
        if (!data_write) begin
          data_words_left <= data_size == 5 ? 8 : 1;
          data_response_address <= data_address;
        end else if (in_memory(data_address)) begin
          for (int lane = 0; lane < 4; lane++)
            if (data_mask[lane]) memory[(data_address - BOOT_ADDR) >> 2][8*lane +: 8] <= data_value[8*lane +: 8];
        end else begin
          if (data_mask != 4'hf) $fatal(1, "Expected full RV32 MMIO write");
          case (data_address)
            REG_DUMP_ADDR: $display("PRECOV_DUMP %016h", {32'b0, data_value});
            STOP_ADDR: begin
              if (data_value !== 32'h0) $fatal(1, "Nonzero stop status %h", data_value);
              $display("PRECOV_STOP");
              $finish;
            end
            default: $fatal(1, "Unexpected MMIO write to %h", data_address);
          endcase
        end
      end
    end
  end
endmodule
