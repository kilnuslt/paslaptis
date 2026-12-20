import { EyeIcon, EyeOffIcon, PaperclipIcon, XIcon } from 'lucide-react';
import { InputGroupAddon, InputGroupButton } from './ui/input-group';
import { Tooltip, TooltipContent, TooltipTrigger } from './ui/tooltip';

export default function EtKeySectionDsKeyActions({
  hasValue,
  visible,
  onToggleVisible,
  onClear,
  onLoadFile,
}: {
  hasValue: boolean;
  visible: boolean;
  onToggleVisible: () => void;
  onClear: () => void;
  onLoadFile: () => void;
}) {
  const visibilityLabel = visible ? 'Hide signing private key' : 'Show signing private key';

  return (
    <InputGroupAddon align="inline-end" className="gap-0">
      {hasValue ? (
        <>
          <Tooltip>
            <TooltipTrigger
              aria-label={visibilityLabel}
              aria-pressed={visible}
              render={<InputGroupButton size="icon-xs" />}
              onClick={onToggleVisible}
            >
              {visible ? <EyeOffIcon aria-hidden="true" /> : <EyeIcon aria-hidden="true" />}
            </TooltipTrigger>
            <TooltipContent side="top">{visibilityLabel}</TooltipContent>
          </Tooltip>
          <Tooltip>
            <TooltipTrigger
              aria-label="Clear signing private key"
              render={<InputGroupButton size="icon-xs" />}
              onClick={onClear}
            >
              <XIcon aria-hidden="true" />
            </TooltipTrigger>
            <TooltipContent side="top">Clear signing private key</TooltipContent>
          </Tooltip>
        </>
      ) : null}
      <Tooltip>
        <TooltipTrigger
          aria-label="Load signing private key from file"
          render={<InputGroupButton size="icon-xs" />}
          onClick={onLoadFile}
        >
          <PaperclipIcon aria-hidden="true" />
        </TooltipTrigger>
        <TooltipContent side="top">Load .pem file</TooltipContent>
      </Tooltip>
    </InputGroupAddon>
  );
}
